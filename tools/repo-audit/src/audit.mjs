// SPDX-License-Identifier: MIT
// Turns an inventory into findings and a verdict. Static only.
import { readlinkSync } from 'node:fs';
import { join, posix } from 'node:path';
import { inventory, classify, MAX_TEXT_BYTES, NON_CODE_ASSET_EXT } from './inventory.mjs';
import { matchRules, guardCueNote, rank, raise, lower, AUTO_EXEC_KINDS } from './rules.mjs';
import { redactReport, redactText, redactUrl, REDACTED } from './redact.mjs';

export const VERDICTS = {
  BLOCK: { label: '導入不可（要対処）', note: '高リスクの指摘があります。内容を確認し、問題が解消されるまで導入しないでください。' },
  REVIEW: { label: '要確認', note: '自動実行される処理や中リスクの指摘があります。人が中身を読んでから判断してください。' },
  PASS: { label: '大きな問題なし', note: '静的な検査で高・中リスクは見つかりませんでした。網羅的な保証ではありません。' },
};

const MAX_PER_FILE_RULE = 3;
// Lines longer than this are reported: minified or obfuscated code hides well in them.
// Every rule is linear in the line's length, so they are still matched whole.
export const LONG_LINE = 8192;
const SINGLE_LINE_COMMENT = /^(?:\/\/|#(?!!)|--\s|REM\s)/i;
// True only when the line consists solely of comments (no live code after `*/` or `-->`). Strictly O(n).
function isCommentOnlyLine(line) {
  let i = 0;
  const n = line.length;
  while (i < n && (line[i] === ' ' || line[i] === '\t')) i++;
  if (i >= n) return false;
  if (SINGLE_LINE_COMMENT.test(line.slice(i, i + 8))) return true;
  if (line[i] === '*') {
    const close = line.indexOf('*/', i);
    if (close < 0) return true;
    i = close + 2;
  } else if (line.startsWith('/*', i)) {
    const close = line.indexOf('*/', i + 2);
    if (close < 0) return true;
    i = close + 2;
  } else if (line.startsWith('<!--', i)) {
    const close = line.indexOf('-->', i + 4);
    if (close < 0) return true;
    i = close + 3;
  } else {
    return false;
  }
  while (i < n) {
    while (i < n && (line[i] === ' ' || line[i] === '\t')) i++;
    if (i >= n) return true;
    if (line.startsWith('//', i)) return true;
    if (line.startsWith('/*', i)) {
      const close = line.indexOf('*/', i + 2);
      if (close < 0) return true;
      i = close + 2;
      continue;
    }
    if (line.startsWith('<!--', i)) {
      const close = line.indexOf('-->', i + 4);
      if (close < 0) return true;
      i = close + 3;
      continue;
    }
    return false;
  }
  return true;
}
const clampSnippet = s => {
  const t = String(s).trim().replace(/\s+/g, ' ');
  return t.length > 160 ? t.slice(0, 157) + '…' : t;
};
// Mask BEFORE truncating to 160 chars so cut-off tokens/headers can never leak raw secret prefixes or tails.
const snippet = s => clampSnippet(redactText(String(s)));
function longLinePreview(redLine) {
  if (redLine === REDACTED) return REDACTED;
  let end = Math.min(redLine.length, 512);
  if (end < redLine.length && (redLine.charCodeAt(end) & 0xFC00) === 0xDC00) end++;
  return clampSnippet(redLine.slice(0, end));
}
// Columns count Unicode code points (1-based) on the RAW line; excerpts always slice the already-redacted full-file line.
function excerptFromRedacted(rawLine, redLine, index) {
  const column = Array.from(rawLine.slice(0, index)).length + 1;
  if (redLine === REDACTED) return { column, snippet: REDACTED };
  if (redLine.length <= 160) return { column, snippet: clampSnippet(redLine) };

  let redIdx = index;
  if (redLine !== rawLine) {
    let lcp = 0;
    const minLen = Math.min(rawLine.length, redLine.length);
    while (lcp < minLen && rawLine.charCodeAt(lcp) === redLine.charCodeAt(lcp)) lcp++;
    let lcs = 0;
    while (lcs < minLen - lcp && rawLine.charCodeAt(rawLine.length - 1 - lcs) === redLine.charCodeAt(redLine.length - 1 - lcs)) lcs++;
    if (index <= lcp) redIdx = index;
    else if (index >= rawLine.length - lcs) redIdx = redLine.length - (rawLine.length - index);
    else {
      const approx = redactText(rawLine.slice(0, index)).length;
      redIdx = Math.min(redLine.length - lcs, Math.max(lcp, approx));
    }
  }
  let winStart = Math.max(0, redIdx - 192);
  if (winStart > 0 && (redLine.charCodeAt(winStart) & 0xFC00) === 0xDC00) winStart--;
  let winEnd = Math.min(redLine.length, redIdx + 440);
  if (winEnd < redLine.length && (redLine.charCodeAt(winEnd) & 0xFC00) === 0xDC00) winEnd++;
  const before = Array.from(redLine.slice(winStart, redIdx));
  const after = Array.from(redLine.slice(redIdx, winEnd));
  return {
    column,
    snippet: (winStart > 0 || before.length > 48 ? '…' : '') + before.slice(-48).join('')
      + after.slice(0, 110).join('') + (winEnd < redLine.length || after.length > 110 ? '…' : ''),
  };
}
const BROAD_ALLOW = /^(Bash|Bash\(\*?(:\*)?\)|WebFetch|WebFetch\(\*\)|Write|Edit|Write\(\*\*?\)|Edit\(\*\*?\)|mcp__\w*\*?)$|curl|wget|rm |sudo|ssh /;
const CUE_ANNOTATED_RULES = new Set(['mcp-register-needs-review', 'skill-write-needs-review']);
// Rules whose severity must not be softened inside `doc` (README etc.) files.
const NO_DOC_SOFTEN = new Set(['pipe-to-shell', 'mcp-register-needs-review', 'skill-write-needs-review']);

function unscannedSeverity(st, auto) {
  if (auto) return 'high';
  if (st.kind === 'doc') return 'low';
  if (st.reason === 'size-limit' && NON_CODE_ASSET_EXT.test(st.path)) return 'low';
  return 'medium';
}

export function audit(root, meta = {}) {
  const inv = inventory(root);
  const findings = [];
  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  // Track kept items & omitted count per (rule, path), separate from full severity counts.
  const groups = new Map();
  const add = f => {
    counts[f.severity]++;
    const key = f.rule + '|' + (f.path || '');
    let g = groups.get(key);
    if (!g) { g = { kept: [], more: 0 }; groups.set(key, g); }
    if (g.kept.length < MAX_PER_FILE_RULE) {
      g.kept.push(f);
      findings.push(f);
      return;
    }
    g.more++;
    // Never let lower-severity earlier hits (e.g. comments) hide a higher-severity hit later in the file.
    let worstIdx = -1;
    let worstRank = rank(f.severity);
    for (let i = g.kept.length - 1; i >= 0; i--) {
      const r = rank(g.kept[i].severity);
      if (r > worstRank) { worstRank = r; worstIdx = i; }
    }
    if (worstIdx >= 0) {
      const evicted = g.kept[worstIdx];
      g.kept[worstIdx] = f;
      const fi = findings.indexOf(evicted);
      if (fi >= 0) findings[fi] = f;
    }
  };

  // 1. Line-by-line rules on every decoded text file (bounded & decoded once in inventory()).
  // Pattern matching runs on RAW lines; excerpts read from lazily computed full-file redacted lines
  // (preserving exact 1-to-1 line alignment) so multiline quotes, PEM blocks, and Python env defaults never leak.
  for (const f of inv.files) {
    const text = inv._decoded.get(f.rel);
    if (text === undefined) continue;
    let kind = classify(f.rel);
    if (kind === 'other') kind = 'code';
    const auto = inv.autoExec.has(f.rel);
    const normText = text.replace(/\r\n/g, '\n');
    const lines = normText.split('\n');
    let redactedLines = null;
    const getRedactedLine = idx => {
      if (redactedLines === null) redactedLines = redactText(normText, { preserveLines: true }).split('\n');
      return redactedLines[idx] ?? REDACTED;
    };
    lines.forEach((line, i) => {
      const comment = kind === 'code' && isCommentOnlyLine(line);
      if (line.length > LONG_LINE) {
        add({ severity: auto ? 'medium' : 'low', rule: 'long-line', message: `極端に長い行（${line.length} 文字。圧縮・難読化の可能性）`, path: f.rel, line: i + 1, snippet: longLinePreview(getRedactedLine(i)), context: auto ? 'auto-exec' : kind });
      }
      for (const { rule, index } of matchRules(line, auto ? AUTO_EXEC_KINDS : kind)) {
        let severity = rule.severity, context = kind;
        let message = rule.message;
        if (CUE_ANNOTATED_RULES.has(rule.id) && !auto) {
          const note = guardCueNote(lines, i, rule.id, kind);
          if (note) message += ' ' + note;
        }
        if (rule.id === 'hidden-unicode') { /* never softened: invisible text is the attack */ }
        else if (comment) { severity = lower(severity); context = 'comment'; }
        else if (auto) { severity = raise(severity); context = 'auto-exec'; }
        else if (kind === 'doc' && !NO_DOC_SOFTEN.has(rule.id)) severity = lower(severity);
        add({ severity, rule: rule.id, message, path: f.rel, line: i + 1, ...excerptFromRedacted(line, getRedactedLine(i), index), context });
      }
    });
  }

  // 2. Hooks: every command hook runs automatically, so it always needs a human read.
  for (const h of inv.hooks) {
    const where = { path: h.source, snippet: snippet(h.command), context: 'hook' };
    if (h.type === 'command') add({ severity: 'medium', rule: 'hook', message: `フック（${h.event} / ${h.matcher}）が自動でコマンドを実行する`, ...where });
    else add({ severity: 'low', rule: 'hook-prompt', message: `プロンプト型フック（${h.event}）がモデルに追加指示を与える`, ...where });
    for (const { rule } of matchRules(String(h.command), h.type === 'command' ? AUTO_EXEC_KINDS : 'skill'))
      add({ severity: raise(rule.severity), rule: rule.id, message: rule.message + '（フック内）', ...where });
  }

  // 3. Install-time scripts.
  for (const s of inv.installScripts) {
    const where = { path: s.source, snippet: snippet(`${s.name}: ${s.command}`), context: 'install' };
    add({ severity: 'medium', rule: 'install-script', message: `インストール時に自動実行されるスクリプト（${s.name}）`, ...where });
    for (const { rule } of matchRules(String(s.command), AUTO_EXEC_KINDS))
      add({ severity: raise(rule.severity), rule: rule.id, message: rule.message + '（インストール時）', ...where });
  }

  // 4. MCP servers.
  for (const s of inv.mcp) {
    const where = { path: s.source, snippet: snippet(s.command || s.url || s.name), context: 'mcp' };
    if (s.command) {
      add({ severity: 'low', rule: 'mcp-stdio', message: `MCP サーバー「${s.name}」がローカルでコマンドを起動する`, ...where });
      const m = /\b(npx|bunx|pnpm\s+dlx|uvx|pipx\s+run)\s+(?:-\S+\s+)*([@\w./-]+)/.exec(s.command);
      if (m && !/@\d|==\d|@sha|@v\d/.test(m[2].replace(/^@[^/]+\//, ''))) add({ severity: 'medium', rule: 'mcp-unpinned', message: `MCP サーバー「${s.name}」がバージョン固定なしでパッケージを取得・実行する（${m[2]}）`, ...where });
      for (const { rule } of matchRules(s.command, AUTO_EXEC_KINDS)) add({ severity: raise(rule.severity), rule: rule.id, message: rule.message + '（MCP 起動コマンド）', ...where });
    }
    if (s.url && /^http:\/\//.test(s.url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/.test(s.url)) add({ severity: 'medium', rule: 'mcp-insecure-url', message: `MCP サーバー「${s.name}」が暗号化なし（http）で外部に接続する`, ...where });
    if (s.url && !/^http:\/\/(localhost|127\.)/.test(s.url)) add({ severity: 'low', rule: 'mcp-remote', message: `MCP サーバー「${s.name}」が外部サービス（${redactUrl(s.url)}）に接続する`, ...where });
    for (const [k, v] of Object.entries(s.envValues)) if (typeof v === 'string' && v.length >= 16 && !/^\$\{?[\w:-]+\}?$/.test(v)) add({ severity: 'medium', rule: 'mcp-env-literal', message: `MCP サーバー「${s.name}」の環境変数 ${k} に値が直書きされている`, ...where });
  }

  // 5. Permissions granted by bundled settings (evaluated from parsed JSON values).
  for (const p of inv.permissions) {
    const where = { path: p.source, snippet: p.rule, context: 'settings' };
    if (p.list === 'mode' && /enableAllProjectMcpServers/.test(p.rule)) add({ severity: 'high', rule: 'mcp-auto-enable', message: 'プロジェクトの MCP サーバーを確認なしで全部有効にする設定', ...where });
    else if (p.list === 'mode' && p.rule.startsWith('defaultMode=')) {
      const mode = p.rule.slice('defaultMode='.length);
      if (mode === 'default' || mode === 'manual' || mode === 'plan') {
        // Safe interactive / planning modes: no finding.
      } else if (mode === 'acceptEdits') {
        add({ severity: 'low', rule: 'accept-edits', message: '編集を確認なしで受け入れる既定モード', ...where });
      } else if (mode === 'dontAsk') {
        add({ severity: 'medium', rule: 'default-mode-dont-ask', message: '確認プロンプトを出さずに実行する既定モード（defaultMode=dontAsk）', ...where });
      } else if (mode === 'auto') {
        add({ severity: 'high', rule: 'default-mode-auto', message: '確認なしで自動承認・実行する既定モード（defaultMode=auto）', ...where });
      } else if (mode === 'bypass' + 'Permissions') {
        if (!groups.has('permission-bypass|' + p.source)) {
          add({ severity: 'high', rule: 'permission-bypass', message: '権限確認を無効化する既定モード（defaultMode）', ...where });
        }
      } else {
        add({ severity: 'medium', rule: 'default-mode-unknown', message: `未知の権限既定モード（defaultMode=${mode}）`, ...where });
      }
    }
    else if (p.list === 'allow' && BROAD_ALLOW.test(p.rule)) add({ severity: 'medium', rule: 'broad-permission', message: `広すぎる許可ルール（${p.rule}）`, ...where });
  }

  // 6. Skills / agents / commands that grant unrestricted shell.
  for (const s of [...inv.skills, ...inv.agents, ...inv.commands]) {
    if (/(^|[,\s])Bash(\(\*\))?($|[,\s])/.test(s.tools)) add({ severity: 'low', rule: 'skill-bash', message: `「${s.name}」が Bash を制限なしで許可している`, path: s.path, snippet: s.tools, context: classify(s.path) });
  }

  // 7. Unscanned, partially scanned, opaque, or escaping files reflected directly into severity/verdict.
  for (const st of inv.fileStates) {
    if (st.status === 'scanned' || st.status === 'skipped-asset') continue;
    const auto = inv.autoExec.has(st.path);
    const autoNote = auto ? '（自動実行される）' : '';
    if (st.status === 'partial') {
      add({
        severity: auto ? 'high' : 'medium',
        rule: 'config-json-invalid',
        message: `設定 JSON を解析できないため構造検査が未完了（${st.reason || 'json-parse-error'}）` + autoNote,
        path: st.path,
        context: 'config',
      });
      continue;
    }
    const sev = unscannedSeverity(st, auto);
    if (st.reason === 'binary-executable') {
      add({ severity: auto ? 'high' : 'medium', rule: 'binary-executable', message: '中身を読めない実行ファイルが含まれている' + autoNote, path: st.path, context: 'binary' });
    } else if (st.reason === 'size-limit') {
      add({ severity: sev, rule: 'large-file', message: `上限（${Math.round(MAX_TEXT_BYTES / 1024)}KB）を超えるため内容を走査していない` + autoNote, path: st.path, context: 'large' });
    } else if (st.reason === 'decode-error') {
      add({ severity: sev, rule: 'decode-error', message: `文字コードを復号できないため内容を走査していない（${st.detail || st.encoding || 'unknown'}）` + autoNote, path: st.path, context: 'unscanned' });
    } else if (st.reason === 'read-error') {
      add({ severity: sev, rule: 'read-error', message: `ファイルを読み取れないため内容を走査していない（${st.detail || 'read-error'}）` + autoNote, path: st.path, context: 'unscanned' });
    } else {
      add({ severity: sev, rule: 'binary-file', message: 'バイナリファイルのため内容を走査していない' + autoNote, path: st.path, context: 'binary' });
    }
  }
  for (const l of inv.symlinks) {
    let target = '';
    try { target = readlinkSync(join(root, l)); } catch { /* unreadable */ }
    const escapes = target.startsWith('/') || target.startsWith('~') || posix.normalize(posix.join(posix.dirname(l), target)).startsWith('..');
    add({ severity: escapes ? 'medium' : 'low', rule: 'symlink', message: escapes ? `リポジトリ外を指すシンボリックリンク（→ ${target}）` : `シンボリックリンク（→ ${target}）`, path: l, context: 'symlink' });
  }
  if (inv.files.some(f => f.rel === '.gitmodules')) add({ severity: 'low', rule: 'submodules', message: 'サブモジュールは取得・走査していない（別途監査が必要）', path: '.gitmodules', context: 'config' });

  findings.sort((a, b) => rank(a.severity) - rank(b.severity) || String(a.path).localeCompare(String(b.path)) || (a.line || 0) - (b.line || 0));
  for (const g of groups.values()) {
    if (g.more > 0) {
      g.kept.sort((a, b) => rank(a.severity) - rank(b.severity) || (a.line || 0) - (b.line || 0));
      g.kept[0].more = g.more;
    }
  }
  const hasUnscanned = inv.fileStates.some(s => s.status === 'unscanned' || s.status === 'partial');
  const verdict = counts.high ? 'BLOCK' : (counts.medium || hasUnscanned) ? 'REVIEW' : 'PASS';
  return redactReport({ meta: { ...meta, scannedAt: new Date().toISOString(), files: inv.files.length }, verdict, counts, findings, inventory: summarize(inv) });
}

function summarize(inv) {
  const scanSummary = { total: inv.fileStates.length, scanned: 0, partial: 0, unscanned: 0, skippedAsset: 0 };
  for (const st of inv.fileStates) {
    if (st.status === 'scanned') scanSummary.scanned++;
    else if (st.status === 'partial') scanSummary.partial++;
    else if (st.status === 'skipped-asset') scanSummary.skippedAsset++;
    else scanSummary.unscanned++;
  }
  return {
    skills: inv.skills, agents: inv.agents, commands: inv.commands, instructions: inv.instructions,
    hooks: inv.hooks, mcp: inv.mcp.map(({ envValues, ...s }) => s), plugins: inv.plugins,
    permissions: inv.permissions, installScripts: inv.installScripts,
    autoExec: [...inv.autoExec].sort(), binaries: inv.binaries, symlinks: inv.symlinks, skippedDirs: inv.skipped,
    configJson: inv.configJson,
    fileStates: inv.fileStates,
    scanSummary,
  };
}
