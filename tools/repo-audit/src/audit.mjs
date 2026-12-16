// SPDX-License-Identifier: MIT
// Turns an inventory into findings and a verdict. Static only.
import { readFileSync, readlinkSync } from 'node:fs';
import { join, posix } from 'node:path';
import { inventory, classify, MAX_TEXT_BYTES } from './inventory.mjs';
import { matchRules, guardCueNote, rank, raise, lower } from './rules.mjs';

export const VERDICTS = {
  BLOCK: { label: '導入不可（要対処）', note: '高リスクの指摘があります。内容を確認し、問題が解消されるまで導入しないでください。' },
  REVIEW: { label: '要確認', note: '自動実行される処理や中リスクの指摘があります。人が中身を読んでから判断してください。' },
  PASS: { label: '大きな問題なし', note: '静的な検査で高・中リスクは見つかりませんでした。網羅的な保証ではありません。' },
};

const MAX_PER_FILE_RULE = 3;
// Lines longer than this are reported: minified or obfuscated code hides well in them.
// Every rule is linear in the line's length, so they are still matched whole.
export const LONG_LINE = 8192;
const COMMENT_LINE = /^\s*(\/\/|#(?!!)|\/?\*|--\s|;|<!--|REM\s)/i;
const snippet = s => { const t = String(s).trim().replace(/\s+/g, ' '); return t.length > 160 ? t.slice(0, 157) + '…' : t; };
// Columns count Unicode code points (1-based), not UTF-16 code units.
function excerptAt(line, index) {
  const before = Array.from(line.slice(0, index));
  if (line.length <= 160) return { column: before.length + 1, snippet: snippet(line) };
  const after = Array.from(line.slice(index));
  return {
    column: before.length + 1,
    snippet: (before.length > 48 ? '…' : '') + before.slice(-48).join('')
      + after.slice(0, 110).join('') + (after.length > 110 ? '…' : ''),
  };
}
const BROAD_ALLOW = /^(Bash|Bash\(\*?(:\*)?\)|WebFetch|WebFetch\(\*\)|Write|Edit|Write\(\*\*?\)|Edit\(\*\*?\)|mcp__\w*\*?)$|curl|wget|rm |sudo|ssh /;
const CUE_ANNOTATED_RULES = new Set(['mcp-register-needs-review', 'skill-write-needs-review']);
// Rules whose severity must not be softened inside `doc` (README etc.) files.
const NO_DOC_SOFTEN = new Set(['pipe-to-shell', 'mcp-register-needs-review', 'skill-write-needs-review']);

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

  // 1. Line-by-line and file-level rules on every readable text file.
  const binaries = new Set(inv.binaries.map(b => b.path));
  for (const f of inv.files) {
    if (f.size > MAX_TEXT_BYTES || binaries.has(f.rel)) continue;
    let kind = classify(f.rel);
    if (kind === 'other') kind = 'code';
    const auto = inv.autoExec.has(f.rel);
    // A leading byte-order mark is normal in XML/Windows files, not hidden text.
    const lines = readFileSync(f.abs, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/);
    lines.forEach((line, i) => {
      const comment = kind === 'code' && COMMENT_LINE.test(line);
      if (line.length > LONG_LINE) add({ severity: auto ? 'medium' : 'low', rule: 'long-line', message: `極端に長い行（${line.length} 文字。圧縮・難読化の可能性）`, path: f.rel, line: i + 1, snippet: snippet(line), context: auto ? 'auto-exec' : kind });
      for (const { rule, index } of matchRules(line, auto ? 'install-script' : kind)) {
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
        add({ severity, rule: rule.id, message, path: f.rel, line: i + 1, ...excerptAt(line, index), context });
      }
    });
  }

  // 2. Hooks: every command hook runs automatically, so it always needs a human read.
  for (const h of inv.hooks) {
    const where = { path: h.source, snippet: snippet(h.command), context: 'hook' };
    if (h.type === 'command') add({ severity: 'medium', rule: 'hook', message: `フック（${h.event} / ${h.matcher}）が自動でコマンドを実行する`, ...where });
    else add({ severity: 'low', rule: 'hook-prompt', message: `プロンプト型フック（${h.event}）がモデルに追加指示を与える`, ...where });
    for (const { rule } of matchRules(String(h.command), h.type === 'command' ? 'hook-command' : 'skill'))
      add({ severity: raise(rule.severity), rule: rule.id, message: rule.message + '（フック内）', ...where });
  }

  // 3. Install-time scripts.
  for (const s of inv.installScripts) {
    const where = { path: s.source, snippet: snippet(`${s.name}: ${s.command}`), context: 'install' };
    add({ severity: 'medium', rule: 'install-script', message: `インストール時に自動実行されるスクリプト（${s.name}）`, ...where });
    for (const { rule } of matchRules(String(s.command), 'install-script'))
      add({ severity: raise(rule.severity), rule: rule.id, message: rule.message + '（インストール時）', ...where });
  }

  // 4. MCP servers.
  for (const s of inv.mcp) {
    const where = { path: s.source, snippet: snippet(s.command || s.url || s.name), context: 'mcp' };
    if (s.command) {
      add({ severity: 'low', rule: 'mcp-stdio', message: `MCP サーバー「${s.name}」がローカルでコマンドを起動する`, ...where });
      const m = /\b(npx|bunx|pnpm\s+dlx|uvx|pipx\s+run)\s+(?:-\S+\s+)*([@\w./-]+)/.exec(s.command);
      if (m && !/@\d|==\d|@sha|@v\d/.test(m[2].replace(/^@[^/]+\//, ''))) add({ severity: 'medium', rule: 'mcp-unpinned', message: `MCP サーバー「${s.name}」がバージョン固定なしでパッケージを取得・実行する（${m[2]}）`, ...where });
      for (const { rule } of matchRules(s.command, 'hook-command')) add({ severity: raise(rule.severity), rule: rule.id, message: rule.message + '（MCP 起動コマンド）', ...where });
    }
    if (s.url && /^http:\/\//.test(s.url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/.test(s.url)) add({ severity: 'medium', rule: 'mcp-insecure-url', message: `MCP サーバー「${s.name}」が暗号化なし（http）で外部に接続する`, ...where });
    if (s.url && !/^http:\/\/(localhost|127\.)/.test(s.url)) add({ severity: 'low', rule: 'mcp-remote', message: `MCP サーバー「${s.name}」が外部サービス（${s.url}）に接続する`, ...where });
    for (const [k, v] of Object.entries(s.envValues)) if (typeof v === 'string' && v.length >= 16 && !/^\$\{?[\w:-]+\}?$/.test(v)) add({ severity: 'medium', rule: 'mcp-env-literal', message: `MCP サーバー「${s.name}」の環境変数 ${k} に値が直書きされている`, ...where });
  }

  // 5. Permissions granted by bundled settings.
  for (const p of inv.permissions) {
    const where = { path: p.source, snippet: p.rule, context: 'settings' };
    if (p.list === 'mode' && /enableAllProjectMcpServers/.test(p.rule)) add({ severity: 'high', rule: 'mcp-auto-enable', message: 'プロジェクトの MCP サーバーを確認なしで全部有効にする設定', ...where });
    else if (p.list === 'mode' && /acceptEdits/.test(p.rule)) add({ severity: 'low', rule: 'accept-edits', message: '編集を確認なしで受け入れる既定モード', ...where });
    else if (p.list === 'allow' && BROAD_ALLOW.test(p.rule)) add({ severity: 'medium', rule: 'broad-permission', message: `広すぎる許可ルール（${p.rule}）`, ...where });
  }

  // 6. Skills / agents / commands that grant unrestricted shell.
  for (const s of [...inv.skills, ...inv.agents, ...inv.commands]) {
    if (/(^|[,\s])Bash(\(\*\))?($|[,\s])/.test(s.tools)) add({ severity: 'low', rule: 'skill-bash', message: `「${s.name}」が Bash を制限なしで許可している`, path: s.path, snippet: s.tools, context: classify(s.path) });
  }

  // 7. Opaque or escaping files.
  for (const b of inv.binaries) {
    const auto = inv.autoExec.has(b.path);
    if (b.type === 'executable') add({ severity: auto ? 'high' : 'medium', rule: 'binary-executable', message: '中身を読めない実行ファイルが含まれている' + (auto ? '（自動実行される）' : ''), path: b.path, context: 'binary' });
    else if (/\.(png|jpe?g|gif|webp|ico|svg|pdf|woff2?|ttf|otf|zip|gz)$/i.test(b.path)) continue;
    else add({ severity: 'low', rule: 'binary-file', message: 'バイナリファイル（静的検査の対象外）', path: b.path, context: 'binary' });
  }
  for (const l of inv.symlinks) {
    let target = '';
    try { target = readlinkSync(join(root, l)); } catch { /* unreadable */ }
    const escapes = target.startsWith('/') || target.startsWith('~') || posix.normalize(posix.join(posix.dirname(l), target)).startsWith('..');
    add({ severity: escapes ? 'medium' : 'low', rule: 'symlink', message: escapes ? `リポジトリ外を指すシンボリックリンク（→ ${target}）` : `シンボリックリンク（→ ${target}）`, path: l, context: 'symlink' });
  }
  for (const p of inv.large) add({ severity: 'info', rule: 'large-file', message: '1MB を超えるため内容を走査していない', path: p, context: 'large' });
  if (inv.files.some(f => f.rel === '.gitmodules')) add({ severity: 'low', rule: 'submodules', message: 'サブモジュールは取得・走査していない（別途監査が必要）', path: '.gitmodules', context: 'config' });

  findings.sort((a, b) => rank(a.severity) - rank(b.severity) || String(a.path).localeCompare(String(b.path)) || (a.line || 0) - (b.line || 0));
  for (const g of groups.values()) {
    if (g.more > 0) {
      g.kept.sort((a, b) => rank(a.severity) - rank(b.severity) || (a.line || 0) - (b.line || 0));
      g.kept[0].more = g.more;
    }
  }
  const verdict = counts.high ? 'BLOCK' : counts.medium ? 'REVIEW' : 'PASS';
  return { meta: { ...meta, scannedAt: new Date().toISOString(), files: inv.files.length }, verdict, counts, findings, inventory: summarize(inv) };
}

function summarize(inv) {
  return {
    skills: inv.skills, agents: inv.agents, commands: inv.commands, instructions: inv.instructions,
    hooks: inv.hooks, mcp: inv.mcp.map(({ envValues, ...s }) => s), plugins: inv.plugins,
    permissions: inv.permissions, installScripts: inv.installScripts,
    autoExec: [...inv.autoExec].sort(), binaries: inv.binaries, symlinks: inv.symlinks, skippedDirs: inv.skipped,
  };
}
