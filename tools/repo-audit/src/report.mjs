// SPDX-License-Identifier: MIT
// Markdown & JSON report formatters. Output is always passed through the redaction layer.
import { VERDICTS } from './audit.mjs';
import { visible, jsonSafe } from './sanitize.mjs';
import { redactReport } from './redact.mjs';

const SEV_LABEL = { high: '高', medium: '中', low: '低', info: '情報' };
// Every string that can come from the audited repository goes through esc():
// invisible/bidi/tag characters become visible <U+XXXX> markers, and table/code syntax is neutralised.
const esc = s => visible(s).replace(/\|/g, '\\|').replace(/`/g, 'ˋ');
const code = s => '`' + esc(s) + '`';

function table(head, rows) {
  if (!rows.length) return '_なし_\n';
  return `| ${head.join(' | ')} |\n|${head.map(() => '---').join('|')}|\n` + rows.map(r => `| ${r.join(' | ')} |`).join('\n') + '\n';
}

export function toJson(r) {
  return jsonSafe(JSON.stringify(redactReport(r), null, 2)) + '\n';
}

export function toMarkdown(raw) {
  const r = redactReport(raw);
  const v = VERDICTS[r.verdict], inv = r.inventory, m = r.meta;
  const out = [];
  out.push(`# 導入監査レポート：${esc(m.target || '')}`, '');
  out.push(`**判定：${v.label}**（高 ${r.counts.high}・中 ${r.counts.medium}・低 ${r.counts.low}・情報 ${r.counts.info}）`, '', v.note, '');
  const metaRows = [['対象', code(m.target)], ['走査ファイル数', esc(m.files)], ['走査日時', esc(m.scannedAt)]];
  if (m.commit) metaRows.splice(1, 0, ['コミット', code(m.commit)]);
  out.push(table(['項目', '値'], metaRows));

  out.push('## 何が入っているか', '');
  out.push(`### スキル（${inv.skills.length}）`, '', table(['名前', '場所', '許可ツール', '説明'], inv.skills.map(s => [esc(s.name), code(s.path), esc(s.tools) || '—', esc(String(s.description ?? '').slice(0, 120))])));
  out.push(`### フック（${inv.hooks.length}）※自動実行`, '', table(['イベント', 'マッチャ', '種類', 'コマンド', '定義場所'], inv.hooks.map(h => [esc(h.event), code(h.matcher), esc(h.type), code(String(h.command).slice(0, 160)), code(h.source)])));
  out.push(`### MCP サーバー（${inv.mcp.length}）`, '', table(['名前', '接続', '起動コマンド / URL', '環境変数', '定義場所'], inv.mcp.map(s => [esc(s.name), esc(s.transport), code(s.command || s.url), esc(s.env.join(', ')) || '—', code(s.source)])));
  out.push(`### プラグイン・マーケットプレイス（${inv.plugins.length}）`, '', table(['名前', '版', '種類', '場所'], inv.plugins.map(p => [esc(p.name), esc(p.version) || '—', p.marketplace ? 'marketplace' : 'plugin', code(p.path)])));
  out.push(`### エージェント・コマンド（${inv.agents.length + inv.commands.length}）`, '', table(['種類', '名前', '場所', '許可ツール'], [...inv.agents.map(a => ['agent', a]), ...inv.commands.map(c => ['command', c])].map(([k, a]) => [k, esc(a.name), code(a.path), esc(a.tools) || '—'])));
  out.push(`### モデルへの指示ファイル（${inv.instructions.length}）`, '', inv.instructions.length ? inv.instructions.map(i => `- ${code(i.path)}`).join('\n') + '\n' : '_なし_\n');
  out.push(`### 権限設定（${inv.permissions.length}）`, '', table(['ルール', '種類', '定義場所'], inv.permissions.map(p => [code(p.rule), esc(p.list), code(p.source)])));
  out.push(`### インストール時スクリプト（${inv.installScripts.length}）`, '', table(['名前', 'コマンド', '定義場所'], inv.installScripts.map(s => [esc(s.name), code(s.command), code(s.source)])));
  if (inv.autoExec.length) out.push('### 自動実行されるファイル', '', inv.autoExec.map(p => `- ${code(p)}`).join('\n') + '\n');
  const unscanned = (inv.fileStates || []).filter(s => s.status === 'unscanned' || s.status === 'partial');
  if (unscanned.length) {
    out.push(`### 未走査・部分走査のファイル（${unscanned.length}）`, '',
      table(['場所', '種類', '状態', '理由'], unscanned.map(s => [code(s.path), esc(s.kind), esc(s.status), esc(s.reason || '—')])));
  }

  out.push('## 指摘', '');
  const totalAll = Object.values(r.counts || {}).reduce((a, b) => a + b, 0);
  if (!r.findings.length && !totalAll) out.push('_指摘はありません。_', '');
  for (const sev of ['high', 'medium', 'low', 'info']) {
    const list = r.findings.filter(f => f.severity === sev);
    const total = r.counts?.[sev] ?? list.length;
    if (!list.length && !total) continue;
    out.push(`### ${SEV_LABEL[sev]}（表示 ${list.length} 件／全 ${total} 件）`, '');
    if (list.length) {
      out.push(table(['内容', '場所', '該当箇所'], list.map(f => [
        esc(f.message) + (f.more ? `（ほか${f.more}件）` : ''),
        code(f.path + (f.line ? ':' + f.line + (f.column ? ':' + f.column : '') : '')),
        f.snippet ? code(f.snippet) : '—',
      ])));
    } else {
      out.push('_同一ファイル・同一ルールの上限により一覧は省略されています。_\n');
    }
  }
  out.push('## この検査の限界', '',
    '- 静的なパターン検査です。対象のコードは一切実行していません。見つからないことは安全の保証ではありません。',
    '- 判定が「要確認」以上なら、自動実行される処理（フック・MCP・インストール時スクリプト）とモデルへの指示ファイルを人が読んでください。',
    '- `node_modules` などの依存物とサブモジュールは走査していません。依存パッケージは別途確認が必要です。', '');
  return out.join('\n');
}
