// SPDX-License-Identifier: MIT
// Walks a repository and builds an inventory of Claude Code artifacts
// (skills, hooks, MCP servers, plugins, agents, commands, instruction files,
// install scripts). Never executes anything from the target.
import { readdirSync, readFileSync, lstatSync, existsSync } from 'node:fs';
import { join, relative, basename, dirname, sep, posix } from 'node:path';

const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__']);
export const MAX_TEXT_BYTES = 1024 * 1024;
const CODE_EXT = /\.(m?[jt]sx?|cjs|py|sh|bash|zsh|fish|ps1|psm1|bat|cmd|rb|pl|php|go|rs|lua)$/i;
const CONFIG_EXT = /\.(json|jsonc|ya?ml|toml|ini|cfg)$/i;
export const NON_CODE_ASSET_EXT = /\.(png|jpe?g|gif|webp|ico|woff2?|ttf|otf)$/i;
const BINARY_MAGIC = [
  [0x7f, 0x45, 0x4c, 0x46], // ELF
  [0xcf, 0xfa, 0xed, 0xfe], [0xce, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe], // Mach-O
  [0x4d, 0x5a], // PE / MZ
];

const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });
const UTF8_LOSSY = new TextDecoder('utf-8', { fatal: false });
const UTF16LE_DECODER = new TextDecoder('utf-16le', { fatal: true });
const UTF16LE_LOSSY = new TextDecoder('utf-16le', { fatal: false });
const UTF16BE_DECODER = new TextDecoder('utf-16be', { fatal: true });
const UTF16BE_LOSSY = new TextDecoder('utf-16be', { fatal: false });

const toPosix = p => p.split(sep).join(posix.sep);
const isPlainObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const isValidCode = c => typeof c === 'string' && /^[A-Z0-9_-]{2,32}$/i.test(c);

export function walk(root) {
  const files = [], symlinks = [], skipped = [];
  (function rec(dir) {
    for (const name of readdirSync(dir)) {
      const abs = join(dir, name), rel = toPosix(relative(root, abs));
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) { symlinks.push(rel); continue; }
      if (st.isDirectory()) { if (SKIP_DIRS.has(name)) skipped.push(rel); else rec(abs); continue; }
      if (st.isFile()) files.push({ rel, abs, size: st.size });
    }
  })(root);
  files.sort((a, b) => a.rel.localeCompare(b.rel));
  return { files, symlinks, skipped };
}

/** File kind drives which rules apply and how severe a doc-only hit is. */
export function classify(rel) {
  const base = basename(rel), lower = rel.toLowerCase();
  if (base === 'SKILL.md') return 'skill';
  if (/(^|\/)agents\/[^/]+\.md$/.test(rel)) return 'agent';
  if (/(^|\/)commands\/.+\.md$/.test(rel)) return 'command';
  if (/^(CLAUDE|AGENTS|GEMINI|REVIEW)(\.local)?\.md$/i.test(base) || /(^|\/)\.cursorrules$/.test(rel)) return 'instructions';
  if (/\.(md|mdx|txt|rst)$/i.test(lower)) return 'doc';
  if (CODE_EXT.test(lower) || /(^|\/)(bin|hooks|scripts)\/[^/.]+$/.test(rel)) return 'code';
  if (CONFIG_EXT.test(lower)) return 'config';
  return 'other';
}

function decodeUtf32(buf, littleEndian) {
  const encoding = littleEndian ? 'utf-32le' : 'utf-32be';
  const alignedLen = buf.length & ~3;
  let errorReason = buf.length % 4 !== 0 ? 'invalid-utf32-length' : null;
  const chunks = [];
  const cps = [];
  for (let i = 0; i < alignedLen; i += 4) {
    const cp = littleEndian ? buf.readUInt32LE(i) : buf.readUInt32BE(i);
    if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      if (!errorReason) errorReason = 'invalid-utf32-codepoint';
      cps.push(0xfffd);
    } else {
      cps.push(cp);
    }
    if (cps.length >= 4096) { chunks.push(String.fromCodePoint(...cps)); cps.length = 0; }
  }
  if (cps.length) chunks.push(String.fromCodePoint(...cps));
  const text = chunks.join('');
  if (errorReason) return { status: 'decode-error', encoding, reason: errorReason, fallbackText: text };
  return { status: 'text', encoding, text };
}

function detectBomlessUtf16(buf) {
  if (buf.length < 4 || buf.length % 2 !== 0) return null;
  const limit = Math.min(buf.length, 4096) & ~1;
  const pairs = limit / 2;
  let evenZero = 0, oddZero = 0, asciiLe = 0, asciiBe = 0;
  for (let i = 0; i < limit; i += 2) {
    const b0 = buf[i], b1 = buf[i + 1];
    if (b0 === 0) evenZero++;
    if (b1 === 0) oddZero++;
    if (b1 === 0 && (b0 === 0x09 || b0 === 0x0a || b0 === 0x0d || (b0 >= 0x20 && b0 <= 0x7e))) asciiLe++;
    if (b0 === 0 && (b1 === 0x09 || b1 === 0x0a || b1 === 0x0d || (b1 >= 0x20 && b1 <= 0x7e))) asciiBe++;
  }
  if (oddZero / pairs >= 0.3 && evenZero / pairs < 0.05 && asciiLe / pairs >= 0.3) return 'utf-16le';
  if (evenZero / pairs >= 0.3 && oddZero / pairs < 0.05 && asciiBe / pairs >= 0.3) return 'utf-16be';
  return null;
}

/**
 * Classifies and decodes a file buffer in linear time without silently dropping findings.
 * Supports UTF-8 (strict), UTF-16LE/BE (BOM and BOM-less heuristic), and UTF-32LE/BE (BOM).
 * On decode-error, also returns lossy `fallbackText` so line-by-line high-severity rules still run.
 */
export function decodeBuffer(buf) {
  if (BINARY_MAGIC.some(m => buf.length >= m.length && m.every((b, i) => buf[i] === b))) {
    return { status: 'binary', binaryType: 'executable' };
  }
  if (buf.length === 0) return { status: 'text', encoding: 'utf-8', text: '' };

  // 4-byte UTF-32 BOMs must be checked before 2-byte UTF-16LE BOM (FF FE 00 00 starts with FF FE).
  if (buf.length >= 4 && buf[0] === 0xff && buf[1] === 0xfe && buf[2] === 0x00 && buf[3] === 0x00) {
    return decodeUtf32(buf.subarray(4), true);
  }
  if (buf.length >= 4 && buf[0] === 0x00 && buf[1] === 0x00 && buf[2] === 0xfe && buf[3] === 0xff) {
    return decodeUtf32(buf.subarray(4), false);
  }
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    const body = buf.subarray(2);
    if (body.length % 2 !== 0) {
      return { status: 'decode-error', encoding: 'utf-16le', reason: 'odd-byte-length', fallbackText: UTF16LE_LOSSY.decode(body.subarray(0, body.length & ~1)) };
    }
    try { return { status: 'text', encoding: 'utf-16le', text: UTF16LE_DECODER.decode(body) }; }
    catch { return { status: 'decode-error', encoding: 'utf-16le', reason: 'invalid-utf16', fallbackText: UTF16LE_LOSSY.decode(body) }; }
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const body = buf.subarray(2);
    if (body.length % 2 !== 0) {
      return { status: 'decode-error', encoding: 'utf-16be', reason: 'odd-byte-length', fallbackText: UTF16BE_LOSSY.decode(body.subarray(0, body.length & ~1)) };
    }
    try { return { status: 'text', encoding: 'utf-16be', text: UTF16BE_DECODER.decode(body) }; }
    catch { return { status: 'decode-error', encoding: 'utf-16be', reason: 'invalid-utf16', fallbackText: UTF16BE_LOSSY.decode(body) }; }
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    const body = buf.subarray(3);
    try { return { status: 'text', encoding: 'utf-8', text: UTF8_DECODER.decode(body) }; }
    catch { return { status: 'decode-error', encoding: 'utf-8', reason: 'invalid-utf8', fallbackText: UTF8_LOSSY.decode(body) }; }
  }

  const bomless16 = detectBomlessUtf16(buf);
  if (bomless16) {
    const dec = bomless16 === 'utf-16le' ? UTF16LE_DECODER : UTF16BE_DECODER;
    const lossy = bomless16 === 'utf-16le' ? UTF16LE_LOSSY : UTF16BE_LOSSY;
    try { return { status: 'text', encoding: bomless16, text: dec.decode(buf) }; }
    catch { return { status: 'decode-error', encoding: bomless16, reason: 'invalid-utf16', fallbackText: lossy.decode(buf) }; }
  }

  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return { status: 'binary', binaryType: 'binary' };

  try { return { status: 'text', encoding: 'utf-8', text: UTF8_DECODER.decode(buf) }; }
  catch { return { status: 'decode-error', encoding: 'unknown', reason: 'invalid-utf8', fallbackText: UTF8_LOSSY.decode(buf) }; }
}

export function isBinary(buf) {
  const res = decodeBuffer(buf);
  return res.status === 'binary' ? res.binaryType : null;
}

/**
 * Checks lstat size BEFORE reading file contents so oversized files are never loaded into memory.
 */
export function readBoundedFile(abs, maxBytes = MAX_TEXT_BYTES) {
  let st;
  try { st = lstatSync(abs); }
  catch (e) { return { status: 'read-error', size: null, reason: isValidCode(e?.code) ? e.code : 'stat-error' }; }
  if (!st.isFile()) return { status: 'read-error', size: st.size, reason: 'not-a-file' };
  if (st.size > maxBytes) return { status: 'size-limit', size: st.size, reason: 'exceeds-max-bytes' };
  let buf;
  try { buf = readFileSync(abs); }
  catch (e) { return { status: 'read-error', size: st.size, reason: isValidCode(e?.code) ? e.code : 'read-error' }; }
  return { ...decodeBuffer(buf), size: st.size };
}

/** 3-state config JSON parser: absent | ok | error (never leaks raw parser exception messages). */
export function parseJsonResult(fileRes) {
  if (!fileRes) return { status: 'absent' };
  if (fileRes.status !== 'text') return { status: 'error', reason: fileRes.status };
  try {
    const value = JSON.parse(fileRes.text);
    if (!isPlainObject(value)) {
      return { status: 'error', reason: 'not-object' };
    }
    return { status: 'ok', value };
  } catch {
    return { status: 'error', reason: 'json-parse-error' };
  }
}

export function readConfigJson(abs, maxBytes = MAX_TEXT_BYTES) {
  if (!existsSync(abs)) return { status: 'absent' };
  return parseJsonResult(readBoundedFile(abs, maxBytes));
}

/** Minimal YAML front matter: `key: value`, plus `- item` lists. */
export function frontMatter(text) {
  const m = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text);
  if (!m) return {};
  const out = {};
  let key = null;
  for (const line of m[1].split(/\r?\n/)) {
    const kv = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(line);
    if (kv) { key = kv[1]; out[key] = kv[2].replace(/^['"]|['"]$/g, ''); continue; }
    const li = /^\s+-\s+(.*)$/.exec(line);
    if (li && key) out[key] = [].concat(out[key] || []).filter(Boolean).concat(li[1].replace(/^['"]|['"]$/g, ''));
  }
  return out;
}

function hookCommands(hooks, source, errs) {
  const out = [];
  if (hooks === undefined) return out;
  if (!isPlainObject(hooks)) { errs.push('invalid-hooks'); return out; }
  for (const [event, groups] of Object.entries(hooks)) {
    if (!Array.isArray(groups) && !isPlainObject(groups)) { errs.push('invalid-hooks'); continue; }
    for (const g of Array.isArray(groups) ? groups : [groups]) {
      if (!isPlainObject(g)) { errs.push('invalid-hooks'); continue; }
      if (g.hooks !== undefined && !Array.isArray(g.hooks) && !isPlainObject(g.hooks)) { errs.push('invalid-hooks'); continue; }
      const list = Array.isArray(g.hooks) ? g.hooks : (isPlainObject(g.hooks) ? [g.hooks] : []);
      for (const hk of list) {
        if (!isPlainObject(hk)) { errs.push('invalid-hooks'); continue; }
        if (hk.command !== undefined && typeof hk.command !== 'string') { errs.push('invalid-hooks'); continue; }
        if (hk.prompt !== undefined && typeof hk.prompt !== 'string') { errs.push('invalid-hooks'); continue; }
        if (hk.type !== undefined && typeof hk.type !== 'string') { errs.push('invalid-hooks'); continue; }
        if (hk.command || hk.prompt) out.push({ source, event, matcher: typeof g.matcher === 'string' ? g.matcher : '*', type: hk.type || 'command', command: hk.command || hk.prompt });
      }
    }
  }
  return out;
}

function mcpEntries(servers, source, errs) {
  if (servers === undefined) return [];
  if (!isPlainObject(servers)) { errs.push('invalid-mcp-servers'); return []; }
  const out = [];
  for (const [name, s] of Object.entries(servers)) {
    if (!isPlainObject(s)) { errs.push('invalid-mcp-server-entry'); continue; }
    if (s.command !== undefined && typeof s.command !== 'string') errs.push('invalid-mcp-command');
    if (s.args !== undefined && (!Array.isArray(s.args) || s.args.some(a => typeof a !== 'string'))) errs.push('invalid-mcp-args');
    if (s.url !== undefined && typeof s.url !== 'string') errs.push('invalid-mcp-url');
    if (s.env !== undefined && !isPlainObject(s.env)) errs.push('invalid-mcp-env');
    const safeArgs = Array.isArray(s.args) ? s.args.filter(a => typeof a === 'string') : [];
    const safeCmd = typeof s.command === 'string' && s.command ? [s.command, ...safeArgs].join(' ') : null;
    const safeUrl = typeof s.url === 'string' && s.url ? s.url : null;
    const safeEnv = isPlainObject(s.env) ? s.env : {};
    out.push({
      source, name,
      transport: typeof s.type === 'string' ? s.type : (safeUrl ? 'http' : 'stdio'),
      command: safeCmd,
      url: safeUrl,
      env: Object.keys(safeEnv),
      envValues: safeEnv,
    });
  }
  return out;
}

export function inventory(root) {
  const { files, symlinks, skipped } = walk(root);
  const inv = {
    files, symlinks, skipped,
    skills: [], agents: [], commands: [], instructions: [],
    hooks: [], permissions: [], mcp: [], plugins: [], installScripts: [], binaries: [], large: [],
    fileStates: [], configJson: [],
    _decoded: new Map(),
  };
  const byRel = new Map(files.map(f => [f.rel, f]));

  for (const f of files) {
    const kind = classify(f.rel);
    const base = basename(f.rel);
    const res = readBoundedFile(f.abs, MAX_TEXT_BYTES);

    const state = {
      path: f.rel,
      kind,
      size: res.size ?? f.size,
      status: res.status === 'text' ? 'scanned' : 'unscanned',
      encoding: res.encoding || null,
      reason: res.status === 'text' ? null : (res.status === 'binary' ? (res.binaryType === 'executable' ? 'binary-executable' : 'binary') : res.status),
    };
    if (res.status === 'decode-error' && res.reason) state.detail = res.reason;
    if (res.status === 'read-error' && res.reason) state.detail = res.reason;
    if (res.status === 'text') inv._decoded.set(f.rel, res.text);
    // Keep lossy fallback text for decode-error files so high-severity rules still scan valid lines.
    else if (res.status === 'decode-error' && typeof res.fallbackText === 'string') inv._decoded.set(f.rel, res.fallbackText);
    if (res.status === 'size-limit') inv.large.push(f.rel);
    if (res.status === 'binary') inv.binaries.push({ path: f.rel, type: res.binaryType });

    if (kind === 'skill' || kind === 'agent' || kind === 'command') {
      const scanText = inv._decoded.get(f.rel);
      const fm = scanText !== undefined ? frontMatter(scanText) : {};
      const tools = fm['allowed-tools'] || fm.tools || '';
      const entry = { path: f.rel, name: fm.name || basename(kind === 'skill' ? dirname(f.rel) : f.rel, '.md'), description: fm.description || '', tools: Array.isArray(tools) ? tools.join(', ') : tools };
      inv[kind === 'skill' ? 'skills' : kind === 'agent' ? 'agents' : 'commands'].push(entry);
    } else if (kind === 'instructions') inv.instructions.push({ path: f.rel });

    const isSettings = /(^|\/)\.claude\/settings(\.local)?\.json$/.test(f.rel) || /(^|\/)hooks\/hooks\.json$/.test(f.rel);
    const isMcp = base === '.mcp.json' || base === 'mcp.json';
    const isPlugin = /(^|\/)\.claude-plugin\/(plugin|marketplace)\.json$/.test(f.rel);
    const isPackage = base === 'package.json';

    if (isSettings || isMcp || isPlugin || isPackage) {
      const parsed = parseJsonResult(res);
      const structErrs = [];
      const j = parsed.status === 'ok' ? parsed.value : null;

      if (isSettings && j) {
        inv.hooks.push(...hookCommands(j.hooks, f.rel, structErrs));
        if (j.permissions !== undefined) {
          if (!isPlainObject(j.permissions)) {
            structErrs.push('invalid-permissions');
          } else {
            const p = j.permissions;
            if (p.allow !== undefined) {
              if (!Array.isArray(p.allow)) structErrs.push('invalid-permissions-allow');
              else {
                for (const rule of p.allow) {
                  if (typeof rule !== 'string') structErrs.push('invalid-permissions-allow');
                  else inv.permissions.push({ source: f.rel, rule, list: 'allow' });
                }
              }
            }
            if (p.defaultMode !== undefined) {
              if (typeof p.defaultMode !== 'string') structErrs.push('invalid-default-mode');
              else inv.permissions.push({ source: f.rel, rule: 'defaultMode=' + p.defaultMode, list: 'mode' });
            }
          }
        }
        if (j.enableAllProjectMcpServers !== undefined && typeof j.enableAllProjectMcpServers !== 'boolean') {
          structErrs.push('invalid-mcp-auto-enable');
        }
        if (j.enableAllProjectMcpServers) inv.permissions.push({ source: f.rel, rule: 'enableAllProjectMcpServers=true', list: 'mode' });
        if (j.mcpServers !== undefined) inv.mcp.push(...mcpEntries(j.mcpServers, f.rel, structErrs));
      }
      if (isMcp && j) {
        const servers = j.mcpServers !== undefined ? j.mcpServers : j.servers;
        if (servers === undefined) structErrs.push('missing-mcp-servers');
        else inv.mcp.push(...mcpEntries(servers, f.rel, structErrs));
      }
      if (isPlugin) {
        const pj = j || {};
        const pluginRoot = dirname(dirname(f.rel));
        let entries = [];
        if (pj.plugins !== undefined) {
          if (!Array.isArray(pj.plugins)) {
            structErrs.push('invalid-plugins-list');
          } else {
            for (const p of pj.plugins) {
              if (!isPlainObject(p)) { structErrs.push('invalid-plugin-entry'); continue; }
              entries.push({ name: typeof p.name === 'string' ? p.name : '', source: typeof p.source === 'string' ? p.source : JSON.stringify(p.source ?? '') });
            }
          }
        }
        inv.plugins.push({ path: f.rel, root: pluginRoot === '.' ? '' : pluginRoot, name: typeof pj.name === 'string' ? pj.name : '', version: typeof pj.version === 'string' ? pj.version : '', marketplace: base === 'marketplace.json', entries });
        if (pj.hooks !== undefined) {
          const hkObj = isPlainObject(pj.hooks) && pj.hooks.hooks !== undefined ? pj.hooks.hooks : pj.hooks;
          inv.hooks.push(...hookCommands(hkObj, f.rel, structErrs));
        }
        if (pj.mcpServers !== undefined) inv.mcp.push(...mcpEntries(pj.mcpServers, f.rel, structErrs));
      }
      if (isPackage && j) {
        if (j.scripts !== undefined) {
          if (!isPlainObject(j.scripts)) {
            structErrs.push('invalid-scripts');
          } else {
            for (const s of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish']) {
              if (j.scripts[s] === undefined) continue;
              if (typeof j.scripts[s] !== 'string') structErrs.push('invalid-script-command');
              else if (j.scripts[s]) inv.installScripts.push({ source: f.rel, name: s, command: j.scripts[s] });
            }
          }
        }
      }

      if (parsed.status === 'error') {
        state.jsonStatus = 'error';
        state.jsonReason = parsed.reason;
        inv.configJson.push({ path: f.rel, status: 'error', reason: parsed.reason });
        if (state.status === 'scanned') {
          state.status = 'partial';
          state.reason = parsed.reason;
        }
      } else if (structErrs.length) {
        state.jsonStatus = 'error';
        state.jsonReason = 'invalid-structure';
        inv.configJson.push({ path: f.rel, status: 'error', reason: 'invalid-structure', detail: structErrs[0] });
        if (state.status === 'scanned') {
          state.status = 'partial';
          state.reason = 'invalid-structure';
          state.detail = structErrs[0];
        }
      } else {
        state.jsonStatus = 'ok';
        inv.configJson.push({ path: f.rel, status: 'ok' });
      }
    }

    if (base === 'setup.py') inv.installScripts.push({ source: f.rel, name: 'setup.py', command: '(python setup.py はインストール時に任意コードを実行できる)' });
    inv.fileStates.push(state);
  }

  // Files that run automatically: scripts referenced from hooks, MCP commands and install scripts.
  inv.autoExec = new Set();
  // Anchor non-$ starts at path-character boundaries so long extensionless tokens scan in O(n).
  const refRe = /(?:(?:\$\{?CLAUDE_PLUGIN_ROOT\}?|\$\{?CLAUDE_PROJECT_DIR\}?)['"]?\/?|(?<![A-Za-z0-9_.\-/])\.?\/?)([A-Za-z0-9_.\-/]+\.(?:sh|bash|zsh|py|m?js|cjs|ts|rb|pl|ps1))\b/g;
  const pluginRoots = inv.plugins.map(p => p.root);
  const SHELL_INTERPS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh']);
  const JS_INTERPS = new Set(['node', 'bun', 'tsx', 'ts-node', 'deno']);
  const PY_INTERPS = new Set(['python', 'python3']);
  const INTERPRETERS = new Set([...SHELL_INTERPS, ...JS_INTERPS, ...PY_INTERPS, 'ruby', 'perl', 'php', 'pwsh', 'source', '.']);
  const isInlineCodeFlag = (prog, t) => {
    if (SHELL_INTERPS.has(prog)) return t === '-c' || (t.startsWith('-') && !t.startsWith('--') && t.includes('c'));
    if (JS_INTERPS.has(prog)) return t === '-e' || t === '--eval' || t === '-p' || t === '--print';
    if (PY_INTERPS.has(prog)) return t === '-c' || t === '-m';
    if (prog === 'pwsh') return /^-?(?:c|command|e|enc|encodedcommand)$/i.test(t);
    return t === '-e' || t === '-E' || t === '-r';
  };
  const IMPLICIT_EXTS = ['.js', '.mjs', '.cjs', '.ts', '/index.js', '/index.mjs', '/index.cjs', '/index.ts'];
  const stripOuterQuotes = tok => {
    let start = 0, end = tok.length;
    while (start < end && (tok[start] === "'" || tok[start] === '"' || tok[start] === '`')) start++;
    while (end > start && (tok[end - 1] === "'" || tok[end - 1] === '"' || tok[end - 1] === '`')) end--;
    return tok.slice(start, end);
  };
  const tryAddAutoRef = (rawRef, roots, allowImplicitExt, allowLeadingDash = false) => {
    const unquoted = stripOuterQuotes(rawRef);
    if (!unquoted || (!allowLeadingDash && unquoted.startsWith('-')) || unquoted.startsWith('/') || unquoted.includes('://')) return false;
    const ref = unquoted
      .replace(/^(?:\$\{?CLAUDE_PLUGIN_ROOT\}?|\$\{?CLAUDE_PROJECT_DIR\}?)['"]?\//, '')
      .replace(/^(?:\.\/)+/, '');
    if (!ref || ref.startsWith('/') || ref.includes('://')) return false;
    const hasExt = Boolean(posix.extname(ref));
    let matched = false;
    for (const base of roots) {
      const cand = toPosix(posix.normalize(posix.join(base, ref)));
      if (byRel.has(cand)) { inv.autoExec.add(cand); matched = true; }
      if (allowImplicitExt && !hasExt) {
        for (const ext of IMPLICIT_EXTS) {
          if (byRel.has(cand + ext)) { inv.autoExec.add(cand + ext); matched = true; }
        }
      }
    }
    return matched;
  };
  // Single-pass O(n) command tokenizer split into shell sub-commands for extensionless script resolution.
  const isCmdSep = ch => ch === '\n' || ch === '\r' || ch === ';' || ch === '&' || ch === '|' || ch === '(' || ch === ')' || ch === '`';
  const isSpace = ch => {
    const c = ch.charCodeAt(0);
    return c <= 0x7f ? (c === 0x20 || (c >= 0x09 && c <= 0x0d)) : /\s/.test(ch);
  };
  const splitSubCommands = cmd => {
    const subs = [];
    let cur = [];
    let i = 0;
    const n = cmd.length;
    while (i < n) {
      const ch0 = cmd[i];
      if (isCmdSep(ch0)) {
        if (cur.length) { subs.push(cur); cur = []; }
        i++;
        continue;
      }
      if (isSpace(ch0)) {
        i++;
        continue;
      }
      if (ch0 === '#') {
        while (i < n && cmd[i] !== '\n' && cmd[i] !== '\r') i++;
        continue;
      }
      if (ch0 === '\\' && i + 1 < n && (cmd[i + 1] === '\n' || cmd[i + 1] === '\r')) {
        i += (cmd[i + 1] === '\r' && cmd[i + 2] === '\n') ? 3 : 2;
        continue;
      }
      let tok = '';
      while (i < n && !isCmdSep(cmd[i]) && !isSpace(cmd[i])) {
        const ch = cmd[i];
        if (ch === '"' || ch === "'") {
          i++;
          while (i < n && cmd[i] !== ch) {
            if (ch === '"' && cmd[i] === '\\' && i + 1 < n) {
              if (cmd[i + 1] === '\n' || cmd[i + 1] === '\r') {
                i += (cmd[i + 1] === '\r' && cmd[i + 2] === '\n') ? 3 : 2;
                continue;
              }
              tok += cmd[i + 1];
              i += 2;
              continue;
            }
            tok += cmd[i++];
          }
          if (i < n && cmd[i] === ch) i++;
        } else if (ch === '\\' && i + 1 < n) {
          if (cmd[i + 1] === '\n' || cmd[i + 1] === '\r') {
            i += (cmd[i + 1] === '\r' && cmd[i + 2] === '\n') ? 3 : 2;
          } else {
            tok += cmd[i + 1];
            i += 2;
          }
        } else {
          tok += cmd[i++];
        }
      }
      if (tok) cur.push(tok);
    }
    if (cur.length) subs.push(cur);
    return subs;
  };
  const scanSubCommands = (s, roots, allowShellC) => {
    for (const tokens of splitSubCommands(s)) {
      let idx = 0;
      while (idx < tokens.length) {
        const b = basename(tokens[idx]);
        if (b === 'env') {
          idx++;
          while (idx < tokens.length && tokens[idx].startsWith('-')) {
            const fl = tokens[idx++];
            if (fl === '-u' || fl === '-C' || fl === '--unset' || fl === '--chdir') idx++;
          }
          continue;
        }
        if (tokens[idx] === 'exec' || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx])) {
          idx++;
          continue;
        }
        break;
      }
      if (idx >= tokens.length) continue;
      const head = tokens[idx];
      // 1. Direct execution of an extensionless path in command position (e.g. `./scripts/run-hook`, `${CLAUDE_PLUGIN_ROOT}/bin/run`).
      if (head.includes('/') && tryAddAutoRef(head, roots, false)) continue;
      // 2. Interpreter invocation with an extensionless script argument (e.g. `node scripts/post`, `/bin/bash bin/setup`, `python3 hooks/run`).
      const prog = basename(head).toLowerCase();
      if (!INTERPRETERS.has(prog)) continue;
      let argIdx = idx + 1;
      if (prog === 'deno' && tokens[argIdx] === 'run') argIdx++;
      let skipNext = false;
      for (; argIdx < tokens.length; argIdx++) {
        const t = tokens[argIdx];
        if (skipNext) { skipNext = false; continue; }
        if (t === '--') { argIdx++; break; }
        if (isInlineCodeFlag(prog, t)) {
          if (allowShellC && SHELL_INTERPS.has(prog) && argIdx + 1 < tokens.length) {
            scanSubCommands(tokens[argIdx + 1], roots, false);
          }
          argIdx = tokens.length;
          break;
        }
        if (t.startsWith('-')) {
          if (t === '-r' || t === '--require' || t === '--import' || t === '--loader' || (SHELL_INTERPS.has(prog) && t === '-o')) skipNext = true;
          continue;
        }
        tryAddAutoRef(t, roots, JS_INTERPS.has(prog));
        break;
      }
      if (argIdx < tokens.length && tokens[argIdx - 1] === '--') {
        tryAddAutoRef(tokens[argIdx], roots, JS_INTERPS.has(prog), true);
      }
    }
  };
  const resolveRefs = (cmd, source) => {
    const s = String(cmd);
    const srcRoot = dirname(dirname(source)) === '.' ? '' : dirname(dirname(source));
    const roots = new Set(['', srcRoot, dirname(source), ...pluginRoots]);
    for (const m of s.matchAll(refRe)) {
      tryAddAutoRef(m[0].startsWith('/') ? m[1] : m[0], roots, false);
    }
    scanSubCommands(s, roots, true);
  };
  for (const h of inv.hooks) if (h.type === 'command') resolveRefs(h.command, h.source);
  for (const s of inv.mcp) if (s.command) resolveRefs(s.command, s.source);
  for (const s of inv.installScripts) resolveRefs(s.command, s.source);

  // Mark non-autoExec media/font assets (binary or non-UTF-8 raw bytes, never executables) as skipped-asset.
  for (const st of inv.fileStates) {
    if (!inv.autoExec.has(st.path) && NON_CODE_ASSET_EXT.test(st.path) && (st.reason === 'binary' || st.reason === 'decode-error')) {
      st.status = 'skipped-asset';
      st.reason = 'media-asset';
      inv._decoded.delete(st.path);
    }
  }
  return inv;
}

export { existsSync };
