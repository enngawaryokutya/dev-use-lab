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
const BINARY_MAGIC = [
  [0x7f, 0x45, 0x4c, 0x46], // ELF
  [0xcf, 0xfa, 0xed, 0xfe], [0xce, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe], // Mach-O
  [0x4d, 0x5a], // PE / MZ
];

const toPosix = p => p.split(sep).join(posix.sep);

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

export function isBinary(buf) {
  if (BINARY_MAGIC.some(m => m.every((b, i) => buf[i] === b))) return 'executable';
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return 'binary';
  return null;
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

function readJson(abs) {
  try { return JSON.parse(readFileSync(abs, 'utf8').replace(/^\uFEFF/, '')); } catch { return undefined; }
}

function hookCommands(hooks, source) {
  const out = [];
  if (!hooks || typeof hooks !== 'object') return out;
  for (const [event, groups] of Object.entries(hooks)) {
    for (const g of [].concat(groups || [])) {
      for (const hk of [].concat(g && g.hooks || [])) {
        if (hk && (hk.command || hk.prompt)) out.push({ source, event, matcher: g.matcher ?? '*', type: hk.type || 'command', command: hk.command || hk.prompt });
      }
    }
  }
  return out;
}

function mcpEntries(servers, source) {
  if (!servers || typeof servers !== 'object') return [];
  return Object.entries(servers).map(([name, s]) => ({
    source, name,
    transport: s.type || (s.url ? 'http' : 'stdio'),
    command: s.command ? [s.command, ...(s.args || [])].join(' ') : null,
    url: s.url || null,
    env: s.env ? Object.keys(s.env) : [],
    envValues: s.env || {},
  }));
}

export function inventory(root) {
  const { files, symlinks, skipped } = walk(root);
  const inv = {
    files, symlinks, skipped,
    skills: [], agents: [], commands: [], instructions: [],
    hooks: [], permissions: [], mcp: [], plugins: [], installScripts: [], binaries: [], large: [],
  };
  const byRel = new Map(files.map(f => [f.rel, f]));

  for (const f of files) {
    const kind = classify(f.rel);
    if (kind === 'skill' || kind === 'agent' || kind === 'command') {
      const fm = frontMatter(readFileSync(f.abs, 'utf8'));
      const tools = fm['allowed-tools'] || fm.tools || '';
      const entry = { path: f.rel, name: fm.name || basename(kind === 'skill' ? dirname(f.rel) : f.rel, '.md'), description: fm.description || '', tools: Array.isArray(tools) ? tools.join(', ') : tools };
      inv[kind === 'skill' ? 'skills' : kind === 'agent' ? 'agents' : 'commands'].push(entry);
    } else if (kind === 'instructions') inv.instructions.push({ path: f.rel });

    const base = basename(f.rel);
    if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(f.rel) || /(^|\/)hooks\/hooks\.json$/.test(f.rel)) {
      const j = readJson(f.abs);
      if (j) {
        inv.hooks.push(...hookCommands(j.hooks, f.rel));
        const p = j.permissions || {};
        for (const rule of [].concat(p.allow || [])) inv.permissions.push({ source: f.rel, rule, list: 'allow' });
        if (p.defaultMode) inv.permissions.push({ source: f.rel, rule: 'defaultMode=' + p.defaultMode, list: 'mode' });
        if (j.enableAllProjectMcpServers) inv.permissions.push({ source: f.rel, rule: 'enableAllProjectMcpServers=true', list: 'mode' });
        if (j.mcpServers) inv.mcp.push(...mcpEntries(j.mcpServers, f.rel));
      }
    }
    if (base === '.mcp.json' || base === 'mcp.json') {
      const j = readJson(f.abs);
      if (j) inv.mcp.push(...mcpEntries(j.mcpServers || j.servers, f.rel));
    }
    if (/(^|\/)\.claude-plugin\/(plugin|marketplace)\.json$/.test(f.rel)) {
      const j = readJson(f.abs) || {};
      const pluginRoot = dirname(dirname(f.rel));
      inv.plugins.push({ path: f.rel, root: pluginRoot === '.' ? '' : pluginRoot, name: j.name || '', version: j.version || '', marketplace: base === 'marketplace.json', entries: (j.plugins || []).map(p => ({ name: p.name, source: typeof p.source === 'string' ? p.source : JSON.stringify(p.source) })) });
      if (j.hooks && typeof j.hooks === 'object') inv.hooks.push(...hookCommands(j.hooks.hooks || j.hooks, f.rel));
      if (j.mcpServers && typeof j.mcpServers === 'object') inv.mcp.push(...mcpEntries(j.mcpServers, f.rel));
    }
    if (base === 'package.json') {
      const j = readJson(f.abs);
      for (const s of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish']) {
        if (j && j.scripts && j.scripts[s]) inv.installScripts.push({ source: f.rel, name: s, command: j.scripts[s] });
      }
    }
    if (base === 'setup.py') inv.installScripts.push({ source: f.rel, name: 'setup.py', command: '(python setup.py はインストール時に任意コードを実行できる)' });
    if (f.size > MAX_TEXT_BYTES) inv.large.push(f.rel);
    else {
      const head = readFileSync(f.abs).subarray(0, 8000);
      const bin = isBinary(head);
      if (bin) inv.binaries.push({ path: f.rel, type: bin });
    }
  }

  // Files that run automatically: scripts referenced from hooks, MCP commands and install scripts.
  inv.autoExec = new Set();
  const refRe = /(?:\$\{?CLAUDE_PLUGIN_ROOT\}?|\$\{?CLAUDE_PROJECT_DIR\}?|\.)?\/?([A-Za-z0-9_.\-/]+\.(?:sh|bash|zsh|py|m?js|cjs|ts|rb|pl|ps1))\b/g;
  const pluginRoots = inv.plugins.map(p => p.root);
  const resolveRefs = (cmd, source) => {
    const srcRoot = dirname(dirname(source)) === '.' ? '' : dirname(dirname(source));
    for (const m of String(cmd).matchAll(refRe)) {
      const ref = m[1].replace(/^\.\//, '');
      for (const base of new Set(['', srcRoot, dirname(source), ...pluginRoots])) {
        const cand = toPosix(posix.normalize(posix.join(base, ref)));
        if (byRel.has(cand)) inv.autoExec.add(cand);
      }
    }
  };
  for (const h of inv.hooks) if (h.type === 'command') resolveRefs(h.command, h.source);
  for (const s of inv.mcp) if (s.command) resolveRefs(s.command, s.source);
  for (const s of inv.installScripts) resolveRefs(s.command, s.source);
  return inv;
}

export { existsSync };
