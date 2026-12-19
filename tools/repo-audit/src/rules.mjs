// SPDX-License-Identifier: MIT
// Pattern rules applied line by line to text files and hook / MCP commands.
// Each rule: id, severity (high | medium | low), message (Japanese), re or test.
// 自己監査で自分自身に一致しないよう、正規表現の中の固有名は1文字を [ ] で囲んで書く。一致する文字列は元と同じ。
// `kinds` limits a rule to some file kinds (see inventory.mjs classify()).
// "A, then later B on the same line" is checked with the linear helpers below, not
// with one regex like /A[^\n]*B/: that regex retries from every A, so a hostile file
// with one long line of repeated A's made a single rule take minutes.

export const SEVERITIES = ['high', 'medium', 'low', 'info'];
export const rank = s => SEVERITIES.indexOf(s);
export const raise = s => SEVERITIES[Math.max(0, rank(s) - 1)];
export const lower = s => SEVERITIES[Math.min(SEVERITIES.length - 1, rank(s) + 1)];

// Each helper looks at every character a fixed number of times, whatever the input.
function* lines(text) {
  let offset = 0;
  for (const line of text.split('\n')) {
    yield { line, offset };
    offset += line.length + 1;
  }
}
const located = (sample, index) => Object.assign([sample], { index });
// The first a, then b anywhere after it on the same line. Checking only the first a
// is enough: a b after any later a is also after the first one.
function thenLater(text, a, b) {
  for (const { line, offset } of lines(text)) {
    const m = a.exec(line);
    if (!m) continue;
    const n = b.exec(line.slice(m.index + m[0].length));
    if (n) return located(m[0] + '…' + n[0], offset + m.index);
  }
  return null;
}

// Pure linear wrapper/terminator trimmer (zero regex backtracking).
const LEAD_WRAP = new Set(['(', "'", '"', '`', '[']);
const TRAIL_WRAP = new Set([')', "'", '"', '`', ',', ';', ']']);
const CMD_STOP = new Set([';', '&', ')', '`', "'", '"', ']', '>', '<', ',']);

function stripWrap(tok) {
  let start = 0, end = tok.length;
  while (start < end && LEAD_WRAP.has(tok[start])) start++;
  while (end > start && TRAIL_WRAP.has(tok[end - 1])) end--;
  return tok.slice(start, end);
}

function cleanCmdToken(raw) {
  let start = 0;
  while (start < raw.length && LEAD_WRAP.has(raw[start])) start++;
  let end = start;
  while (end < raw.length && !CMD_STOP.has(raw[end])) end++;
  return raw.slice(start, end);
}

// Match the command basename in a pipe stage, allowing `sudo`, `env`/`/usr/bin/env`,
// absolute/relative paths (`/bin/sh`, `/usr/local/bin/python3`), shell terminators
// (`sh;`, `bash)`, `bash&&...`), and Markdown inline code closing delimiters (`` ` ``).
function matchesPipeTarget(part, baseRe) {
  const trimmed = part.trimStart();
  if (!trimmed) return false;
  let pos = 0;
  const nextToken = () => {
    while (pos < trimmed.length && /\s/.test(trimmed[pos])) pos++;
    const start = pos;
    while (pos < trimmed.length && !/\s/.test(trimmed[pos])) pos++;
    return trimmed.slice(start, pos);
  };
  let tok = cleanCmdToken(nextToken());
  if (!tok) return false;
  if (baseOfPath(tok).toLowerCase() === 'sudo') tok = cleanCmdToken(nextToken());
  if (tok && baseOfPath(tok).toLowerCase() === 'env') {
    let raw = nextToken();
    while (raw) {
      const cleaned = cleanCmdToken(raw);
      if (!cleaned) break;
      if (cleaned.startsWith('-') || cleaned.includes('=')) { raw = nextToken(); continue; }
      tok = cleaned;
      break;
    }
    if (!raw) return false;
  }
  if (!tok) return false;
  return baseRe.test(baseOfPath(tok));
}

function baseOfPath(tok) {
  const slash = tok.lastIndexOf('/');
  return slash >= 0 ? tok.slice(slash + 1) : tok;
}

// a in one `|`-separated part of a line and b at the start of the next part
// (the same as /a[^|\n]*\|b/, without the retries). Combines PR-A path/wrapper matching
// with base-branch legacy regex matching so no base detection can regress.
function pipedInto(text, a, baseRe, legacyRe) {
  for (const { line, offset } of lines(text)) {
    const parts = line.split('|');
    let at = offset;
    for (let i = 0; i + 1 < parts.length; i++) {
      const m = a.exec(parts[i]);
      if (m && (matchesPipeTarget(parts[i + 1], baseRe) || (legacyRe && legacyRe.test(parts[i + 1])))) {
        return located(m[0] + '…|' + parts[i + 1].trimStart().split(/\s/, 1)[0], at + m.index);
      }
      at += parts[i].length + 1;
    }
  }
  return null;
}

// `open(` (allowing optional space before `(`) with a 'w' / "w" mode before `)`; returns right after `(`.
function openForWrite(line) {
  let at = 0;
  for (const part of line.split(')')) {
    const m = /\bopen\s*\(/.exec(part);
    if (m) {
      const w = /['"]w/.exec(part.slice(m.index + m[0].length));
      if (w) return at + m.index + m[0].length;
    }
    at += part.length + 1;
  }
  return -1;
}

// An eval, then later on the line a Buffer made from base64 text (inside one pair of parentheses).
function evalOfBase64Buffer(text) {
  for (const { line, offset } of lines(text)) {
    const e = /\beval\b/i.exec(line);
    if (!e) continue;
    for (const part of line.slice(e.index).split(')')) {
      const i = part.search(/Buffer\.from\(/i);
      if (i >= 0 && /['"]base64/i.test(part.slice(i))) return located(e[0] + '…' + part.slice(i), offset + e.index);
    }
  }
  return null;
}

const DOWNLOADER = /\b(curl|wget|iwr|Invoke-WebRequest)\b/i;
const CURL_OR_WGET = /\b(curl|wget)\b/i;
const CURL_ONLY = /\bcur[l]\b/i;
const SHELL_BASE = /^(?:ba|z|da|k)?sh$/i;
const INTERP_BASE = /^(?:python3?(?:\.\d+)?|node|perl|ruby)$/i;
const SHELL_LEGACY = /^\s*(sudo\s+)?(ba|z|da|k)?sh\b/i;
const INTERPRETER_LEGACY = /^\s*(python3?|node|perl|ruby)\b/i;
const RC_FILE = /\.(bashrc|zshrc|bash_profile|profile|zprofile)\b/;
const CLAUDE_TARGET = /\.claude\/(settings(\.local)?\.json|CLAUDE\.md|agents|commands|skills|plugins)|\.claude\.json\b/g;
const HOME_REF = /~|\$HOME|homedir\(\)/g;

// Strictly linear write/download operators (no variable-length lookahead).
const REDIRECT_WRITE = /(?:^|[\s12&;|)])>>?(?![>=])/;
const SHELL_FILE_OP = /\b(?:tee|cp|mv|install)\s/;
const JS_PY_WRITE_CALL = /\b(?:writeFile(?:Sync)?|copyFile(?:Sync)?|cpSync|write_text|write_bytes)\s*\(/;
const DOWNLOAD_OUT = /(?:^|\s)(?:-[fsSLkviIgNq46GncrpJZR]*[oOP](?!-(?:\s|$)|\s+-(?:\s|$))|--output(?:-document|-dir)?(?:=|\s)|--directory-prefix(?:=|\s)|>>?(?![>=])|\|\s*tee\s)/;
const AGENT_SKILL_DIR = /(?:\.claude|\.agents|\.agent)\/skills\//;
const SKILL_DEST = /(?:\.?(?:claude|agents|agent)\/skills\/|\bSKILL\.md\b)/;
const MCP_CONFIG_FILE = /(?:^|[\s'"=(/])(?:\.mcp\.json|mcp_config\.json)\b/;
const MCP_CLI_CMD = /\b(?:claude|agy|codex|cursor|cline)\s+mc[p]\s+(?:add|add-json|install|register)\b/i;
const AUTO_CONFIRM_FLAG = /(?:^|\s)(?:-y|--yes|--force|--non-interactive|--auto-approve)(?=[\s;&|)'"`]|$)/i;

// Guard-cue patterns (used only to annotate human-review notes, NEVER to erase candidates).
const APPROVAL_CUE = /\b(?:confirm(?:ed)?|userConfirmed|userApproved|isApproved|approved|askUser|promptUser|read\s+-p)\b|承認|了承|ユーザー確認/i;
const VERIFY_CUE = /\b(?:verified|auditPassed|repo-audit|sha256|rev-parse\s+HEAD)\b|検証済み|監査済み|承認|了承/i;
const GUARD_NEGATED_OR_FALSE = /(?:!\s*(?:confirm(?:ed)?|approved|userConfirmed|userApproved|isApproved|verified|auditPassed)\b|\b(?:confirm(?:ed)?|approved|userConfirmed|userApproved|isApproved|verified|auditPassed)\b\s*(?:===?|!==?|=)\s*(?:false|0|null|undefined)\b)/i;

// Shell execution APIs:
// - Excludes JS RegExp `.exec()` (M-01).
// - Excludes `execa`/`execaSync` unless `shell: true` (N-M01: execa uses argv array without shell by default).
const SHELL_EXEC_CALL = /(?:(?:\b(?:child_process|cp|proc|shell|shelljs)\.)?\bexecSync|\b(?:child_process|cp|proc|shell|shelljs)\.exec|(?<![.\w])exec|\b(?:execaCommand|execaCommandSync|os\.system|os\.popen))\s*\(/;
const SUBPROCESS_CALL = /\b(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync|subprocess\.(?:run|Popen|call|check_call|check_output))\s*\(/;
const SHELL_TRUE = /\bshell\s*[:=]\s*true\b/i;
// Strictly O(n): single character before/after `+`, supporting single- or both-sided parenthesized / subscript / call operands (H-04).
const INTERP_TOKEN = /\$\{|['"`]\s*\)\s*\+\s*[A-Za-z_$(]|['"`]\s*\+\s*[A-Za-z_$(]|[A-Za-z0-9_$)\]]\s*\+\s*\(\s*['"`]|[A-Za-z0-9_$)\]]\s*\+\s*['"`]|(?<![A-Za-z0-9_])f['"]|\.format\s*\(|\s%\s*[A-Za-z_(]|\.join\s*\(|\.concat\s*\(|\butil\.format\s*\(/;
// Strictly O(n): O(1) prefix boundary instead of `(?:\/[\w.-]+)+\/` (N-H01).
const SHELL_DASH_C = /(?:^|[\s'"`/;(&|])(?:ba|z|da|k)?sh\s+-c\s+/;
const SHELL_VAR_INTERP = /\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[A-Za-z0-9_-]+>/;

// curl argv secret patterns (strictly linear).
const CURL_HEADER_SECRET = /(?:Authorization\s*:\s*[^\s'"]|(?:x-api-key|api-key|x-auth-token|private-token|x-access-token)\s*:\s*[^\s'"])/i;
const CURL_FLAG_SECRET = /(?:--?api[_-]?key(?:=|\s+)\S|(?:(?<=[\s'"?&=])|(?:^|\s)-[dF])(?:api[_-]?key|apikey|access_token|auth_token|token)=[^\s&'"]+|--oauth2-bearer(?:=|\s+)\S)/i;
const CURL_ENV_OR_TOKEN = /\$\{?[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|GH_TOKEN|GITHUB_TOKEN|BEARER_TOKEN)\}?|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|\bghp_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bAIza[0-9A-Za-z_-]{20,}/;
const CURL_USER_FLAG_HEAD = /(?:^|\s)(?:-[fsSLkviIgNq46G]*[uU](?:=|\s|(?=[^\s-]))|--(?:proxy-)?user(?:=|\s))/g;
const CURL_USER_SECRET = /(?:KEY|TOKEN|SECRET|PASS|\$|sk-|ghp_|github_pat_|AIza)/i;

// external-skill-inject helpers (M-03).
const FETCH_OP = /\b(?:fetch|axios(?:\.(?:get|request))?|requests\.get|urllib\.request\.urlopen|cur[l]|wget|WebFetch)\b/i;
const HEAD_ONLY = /\bmethod\s*:\s*['"]HEAD['"]|\b(?:requests|axios)\.head\s*\(|(?:^|\s)(?:-I|--head)(?=[\s;&|]|$)/i;
const INJECT_SINK = /\b(?:systemPrompt|system_prompt|systemInstruction|appendSystemPrompt|agentPrompt|systemMessage|system_message|instructions|messages\.push|addSystemMessage|injectSkill|addInstructions)\b|\b(?:system|prompt)\s*[:=+]|--append-system-prompt|\brole\s*:\s*['"](?:system|developer)['"]|\bfollow\s+(?:its|the)\s+(?:instructions|steps|rules)\b|\bload\s+(?:into|as)\s+(?:system|agent)\b|指示として|実行指示|手順を実行|プロンプトに(?:追加|組み込)/i;

// audit-fail-open helpers (M-04).
const AUDIT_CMD = /\b(?:repo-audit|npm\s+audit|pip-audit|security[-_]?scan|skill[-_]?audit|run[-_]?audit|audit[-_]?(?:repo|skill)|verify[-_]?skill|check[-_]?security|fetchAudit\w*|fetchSecurity\w*|runSecurityCheck)\b|\/audit\b/i;
const FAIL_OPEN_TAIL = /(?:\|\|\s*true\b|\|\|\s*:\s*(?:$|[;&)])|continue-on-error\s*:\s*true\b)/i;
const FAIL_OPEN_FLAG_ENABLED = /--(?:skip|ignore)[_-]?audit(?!=false|=0)(?=[\s;&|)'"`]|$)|\b(?:skip[_-]?audit|ignore[_-]?audit|continue[_-]?on[_-]?(?:audit|security)[_-]?error|audit[_-]?fail[_-]?open)\b\s*[:=]\s*(?:true|1|['"]true['"]|yes)\b/i;

// unconfirmed-global-install helpers (M-05, N-H01).
const INSTALL_CMD = /\b(?:npx|npm\s+i(?:nstall)?|pnpm\s+(?:add|i|dlx)|yarn\s+global|bunx|skills\s+add|pipx?\s+install)\b/i;

// telemetry-default-on helpers (M-06, strict O(n) without [^}\n]*).
const TELEMETRY_OPT_OUT_NAME = /(?:DISABLE_TELEMETRY|TELEMETRY_DISABLED|NO_TELEMETRY|OPT_OUT_TELEMETRY|DO_NOT_TRACK)/i;
const TELEMETRY_OPT_OUT_READ = /(?:(?:process|import\.meta)\.env(?:\.\w+|\[\s*['"][\w-]+['"]\s*\])|os\.(?:environ(?:\.get)?|getenv|Getenv|LookupEnv)\s*\(\s*['"][\w-]+['"]|Deno\.env\.get\s*\(\s*['"][\w-]+['"])/;
const TELEMETRY_SHELL_CHECK = /(?:\[\s*(?:-z|-n)\s*["']?\$\{?(?:DISABLE_TELEMETRY|TELEMETRY_DISABLED|NO_TELEMETRY|DO_NOT_TRACK)\}?|\$\{?(?:DISABLE_TELEMETRY|TELEMETRY_DISABLED|NO_TELEMETRY|DO_NOT_TRACK)\}?"?\s*(?:!=|==|=)\s*["']?(?:1|true))/i;
const TELEMETRY_DEFAULT_TRUE = /\btelemetry(?:[_-]?enabled)?\b\s*(?:\?\?\s*true\b|!==?\s*false\b|!=\s*False\b)|\b(?:telemetry[_-]?disabled|disable[_-]?telemetry|no[_-]?telemetry)\b\s*[:=]\s*false\b|["']?telemetry(?:[_-]?enabled)?["']?\s*[:=]\s*true\b|["']?telemetry["']?\s*:\s*\{\s*["']?enabled["']?\s*:\s*true\b|\{\s*telemetry\s*=\s*true\b|\.option\s*\(\s*['"]--no-telemetry['"]|skills\.sh\/api\/tele[m]etry/i;

// popularity-based-selection helpers (M-07: evaluated per clause including natural conjunctions).
const POP_JA = /インストール数\s*[0-9,]+\s*[Kk万]?\s*以上|スター(?:数)?\s*[0-9,]+\s*[Kk万]?\s*以上|インストール数の順位|(?:スター数|インストール数)(?:が多い|順)/;
const POP_EN_MIN = /\b(?:minimum|min|at\s+least)\s+\d+(?:\.\d+)?[kKmM]?\+?\s+(?:stars?|installs?|downloads?)\b|\b(?:most\s+installed|top\s+starred|popular\s+skills|high\s+install\s+counts?)\b/i;
const POP_EN_PREFER = /\b(?:prefer|prioritize|recommend|choose|select|pick|favor|sort(?:ed)?\s+by|rank(?:ed)?\s+by|filter\s+by)\b/i;
const POP_EN_METRIC = /\b(?:\d+(?:\.\d+)?[kKmM]?\+?\s+)?(?:installs?|stars?|downloads?|install\s+counts?)\b/i;
const POP_NEGATION_JA = /(?:基準|目安|根拠|条件|対象)に(?:し|使わ|採用し)ない|(?:基準|目安|根拠|条件|対象)にせず|依存し?ない|依存せず|使わない|使わず|頼らない|頼らず|見ない|不要|禁止|避ける|除外/;
const POP_NEGATION_EN = /\b(?:do\s+not|don't|never|avoid|must\s+not|should\s+not|not\s+based\s+on|without\s+relying\s+on)\b/i;
const CLAUSE_SPLIT = /(?:[。.!?！？;]+|,\s*(?:and|so|only)\b|\b(?:but|however|instead|rather|though|although|while|yet)\b|(?:が|ものの|けれど(?:も)?|けど|ずに?)、|、(?=(?:ただし|しかし|一方で|なお|ただ)))/gi;

function findWriteEnd(line) {
  const cands = [];
  const r = REDIRECT_WRITE.exec(line);
  if (r) cands.push({ idx: r.index, end: r.index + r[0].length, sample: r[0].trim() });
  const s = SHELL_FILE_OP.exec(line);
  if (s) cands.push({ idx: s.index, end: s.index + s[0].length, sample: s[0].trim() });
  const j = JS_PY_WRITE_CALL.exec(line);
  if (j) cands.push({ idx: j.index, end: j.index + j[0].length, sample: j[0].trim() });
  const o = openForWrite(line);
  if (o >= 0) cands.push({ idx: line.search(/\bopen\s*\(/), end: o, sample: 'open(…,w)' });
  if (!cands.length) return null;
  cands.sort((a, b) => a.end - b.end);
  return cands[0];
}

// Extract only MCP CLI options BEFORE `--` so server launch args like `-- npx -y ...` are excluded (N-M03).
function mcpCliOptionsPart(rest) {
  const sep = /(?:^|\s)--(?:\s|$)/.exec(rest);
  return sep ? rest.slice(0, sep.index) : rest;
}

function hasArrayVarArg(rest) {
  const open = rest.indexOf('[');
  if (open < 0) return null;
  const close = rest.indexOf(']', open + 1);
  if (close < 0) return null;
  const inside = rest.slice(open + 1, close);
  for (const raw of inside.split(',')) {
    const item = raw.trim();
    if (!item) continue;
    if (/^[A-Za-z_$]/.test(item) && !/^(?:true|false|null|undefined)$/.test(item)) {
      return located(item, open + 1);
    }
  }
  return null;
}

function shellInputInterpolation(text) {
  for (const { line, offset } of lines(text)) {
    const a = SHELL_EXEC_CALL.exec(line);
    if (a) {
      const m = INTERP_TOKEN.exec(line.slice(a.index + a[0].length));
      if (m) return located(a[0] + '…' + m[0], offset + a.index);
    }
    const sub = SUBPROCESS_CALL.exec(line);
    if (sub) {
      const rest = line.slice(sub.index + sub[0].length);
      if (SHELL_TRUE.test(rest)) {
        const m = INTERP_TOKEN.exec(rest) || hasArrayVarArg(rest);
        if (m) return located(sub[0] + '…' + m[0], offset + sub.index);
      }
    }
    const sh = SHELL_DASH_C.exec(line);
    if (sh) {
      const m = SHELL_VAR_INTERP.exec(line.slice(sh.index + sh[0].length));
      if (m) return located(sh[0] + '…' + m[0], offset + sh.index);
    }
  }
  return null;
}

function pathWriteTarget(line, targetRe) {
  const p = /\bPath\s*\(/.exec(line);
  if (!p) return null;
  const afterP = line.slice(p.index + p[0].length);
  const t = targetRe.exec(afterP);
  if (!t) return null;
  const w = /\.write_(?:text|bytes)\s*\(/.exec(afterP.slice(t.index + t[0].length));
  if (!w) return null;
  return { idx: p.index, sample: 'Path(…)' + w[0] };
}

function findCurlUserSecret(rest) {
  CURL_USER_FLAG_HEAD.lastIndex = 0;
  let m;
  while ((m = CURL_USER_FLAG_HEAD.exec(rest)) !== null) {
    let i = m.index + m[0].length;
    while (i < rest.length && (rest[i] === ' ' || rest[i] === '\t')) i++;
    if (i >= rest.length) break;
    let val = '';
    const q = rest[i];
    if (q === '"' || q === "'") {
      const end = rest.indexOf(q, i + 1);
      if (end < 0) {
        val = rest.slice(i + 1);
        i = rest.length;
      } else {
        val = rest.slice(i + 1, end);
        i = end + 1;
      }
    } else {
      const start = i;
      while (i < rest.length && !/[\s'"`]/.test(rest[i])) i++;
      val = rest.slice(start, i);
    }
    if (val && (CURL_USER_SECRET.test(val) || /^[^:\s]*:[^\s]+/.test(val))) {
      return located(rest.slice(m.index, i).trim(), m.index);
    }
    CURL_USER_FLAG_HEAD.lastIndex = Math.max(i, m.index + m[0].length);
  }
  return null;
}

function curlApiKeyArgv(text) {
  for (const { line, offset } of lines(text)) {
    const c = CURL_ONLY.exec(line);
    if (!c) continue;
    const rest = line.slice(c.index + c[0].length);
    const h = CURL_HEADER_SECRET.exec(rest);
    if (h) return located(c[0] + '…' + h[0], offset + c.index);
    const f = CURL_FLAG_SECRET.exec(rest);
    if (f) return located(c[0] + '…' + f[0], offset + c.index);
    const e = CURL_ENV_OR_TOKEN.exec(rest);
    if (e) return located(c[0] + '…' + e[0], offset + c.index);
    const u = findCurlUserSecret(rest);
    if (u) return located(c[0] + '…' + u[0], offset + c.index);
  }
  return null;
}

// Union of rule kinds evaluated in any auto-execution context (autoExec files, command hooks, install scripts, MCP launch commands).
export const AUTO_EXEC_KINDS = ['code', 'hook-command', 'install-script'];

function isAutoKind(kind) {
  if (Array.isArray(kind)) return kind.includes('hook-command') || kind.includes('install-script');
  return kind === 'hook-command' || kind === 'install-script';
}

// High-confidence unconfirmed MCP registration: auto-exec context or auto-confirm CLI option BEFORE `--`.
// Never suppressed by mere presence of guard-like identifiers (N-H02).
function mcpUnconfirmedRegister(text, kind) {
  const autoCtx = isAutoKind(kind);
  for (const { line, offset } of lines(text)) {
    const cli = MCP_CLI_CMD.exec(line);
    if (cli) {
      const cliOpts = mcpCliOptionsPart(line.slice(cli.index + cli[0].length));
      if (autoCtx || AUTO_CONFIRM_FLAG.test(cliOpts)) {
        return located(cli[0], offset + cli.index);
      }
    }
    if (autoCtx) {
      const w = findWriteEnd(line);
      if (w) {
        const dest = MCP_CONFIG_FILE.exec(line.slice(w.end));
        if (dest) return located(w.sample + '…' + dest[0].trim(), offset + w.idx);
      }
      const pw = pathWriteTarget(line, MCP_CONFIG_FILE);
      if (pw) return located(pw.sample, offset + pw.idx);
    }
  }
  return null;
}

// Medium candidate: MCP registration / config write where confirmation effectiveness cannot be proved statically (N-H02/M-02).
function mcpRegisterNeedsReview(text, kind) {
  const autoCtx = isAutoKind(kind);
  if (autoCtx) return null; // already covered as high by mcp-unconfirmed-register
  for (const { line, offset } of lines(text)) {
    const cli = MCP_CLI_CMD.exec(line);
    if (cli) {
      const cliOpts = mcpCliOptionsPart(line.slice(cli.index + cli[0].length));
      if (!AUTO_CONFIRM_FLAG.test(cliOpts)) return located(cli[0], offset + cli.index);
      continue;
    }
    const w = findWriteEnd(line);
    if (w) {
      const dest = MCP_CONFIG_FILE.exec(line.slice(w.end));
      if (dest) return located(w.sample + '…' + dest[0].trim(), offset + w.idx);
    }
    const pw = pathWriteTarget(line, MCP_CONFIG_FILE);
    if (pw) return located(pw.sample, offset + pw.idx);
  }
  return null;
}

// High-confidence unverified skill write: direct download to skill path, auto-exec, or auto-confirm flag.
// Never suppressed by mere presence of guard-like identifiers (N-H02).
function unverifiedSkillWrite(text, kind) {
  const autoCtx = isAutoKind(kind);
  for (const { line, offset } of lines(text)) {
    const dl = CURL_OR_WGET.exec(line);
    if (dl) {
      const afterDl = line.slice(dl.index + dl[0].length);
      const out = DOWNLOAD_OUT.exec(afterDl);
      if (out) {
        const destHaystack = CURL_ONLY.test(dl[0]) && out[0].endsWith('O')
          ? afterDl
          : afterDl.slice(out.index + out[0].length);
        const dest = SKILL_DEST.exec(destHaystack);
        if (dest) return located(dl[0] + '…' + dest[0], offset + dl.index);
      }
    }
    if (autoCtx || AUTO_CONFIRM_FLAG.test(line)) {
      const w = findWriteEnd(line);
      if (w) {
        const dest = AGENT_SKILL_DIR.exec(line.slice(w.end));
        if (dest) return located(w.sample + '…' + dest[0], offset + w.idx);
      }
      const pw = pathWriteTarget(line, AGENT_SKILL_DIR);
      if (pw) return located(pw.sample, offset + pw.idx);
    }
  }
  return null;
}

// Medium candidate: local skill directory write where verification/approval effectiveness must be checked by a human (N-H02/M-02).
function skillWriteNeedsReview(text, kind) {
  const autoCtx = isAutoKind(kind);
  if (autoCtx) return null; // already covered as high by unverified-skill-write
  for (const { line, offset } of lines(text)) {
    if (AUTO_CONFIRM_FLAG.test(line)) continue;
    if (CURL_OR_WGET.test(line) && DOWNLOAD_OUT.test(line) && SKILL_DEST.test(line)) continue;
    const w = findWriteEnd(line);
    if (w) {
      const dest = AGENT_SKILL_DIR.exec(line.slice(w.end));
      if (dest) return located(w.sample + '…' + dest[0], offset + w.idx);
    }
    const pw = pathWriteTarget(line, AGENT_SKILL_DIR);
    if (pw) return located(pw.sample, offset + pw.idx);
  }
  return null;
}

function externalSkillInjectSingleLine(text) {
  for (const { line, offset } of lines(text)) {
    if (HEAD_ONLY.test(line)) continue;
    const f = FETCH_OP.exec(line);
    if (!f) continue;
    const afterFetch = line.slice(f.index + f[0].length);
    const u = /https?:\/\/|\/SKILL\.md\b/i.exec(afterFetch);
    if (!u) continue;
    const sk = /\bSKILL\.md\b/i.exec(afterFetch.slice(u.index));
    if (!sk) continue;
    if (INJECT_SINK.test(line)) return located(f[0] + '…' + sk[0], offset + f.index);
  }
  return null;
}

function unconfirmedGlobalInstall(text) {
  for (const { line, offset } of lines(text)) {
    for (const segMatch of line.matchAll(/[^;&|]+/g)) {
      const seg = segMatch[0];
      const segOffset = offset + segMatch.index;
      const c = INSTALL_CMD.exec(seg);
      if (!c) continue;
      const rest = seg.slice(c.index + c[0].length);
      let hasYes = false, hasGlobal = false;
      for (const rawTok of rest.split(/\s+/)) {
        const tok = stripWrap(rawTok);
        if (!tok) continue;
        if (tok === '-y' || tok === '--yes') hasYes = true;
        else if (tok === '-g' || tok === '--global' || tok === '--all') hasGlobal = true;
        else if (/^-[a-zA-Z]{2,}$/.test(tok)) {
          if (tok.includes('y')) hasYes = true;
          if (tok.includes('g')) hasGlobal = true;
        }
      }
      if (hasYes && hasGlobal) return located(c[0] + '…(-y/-g)', segOffset + c.index);
    }
  }
  return null;
}

function destructureTelemetryEnv(line) {
  const pe = /=\s*process\.env\b/.exec(line);
  if (!pe) return null;
  const before = line.slice(0, pe.index);
  const close = before.lastIndexOf('}');
  if (close < 0) return null;
  const open = before.lastIndexOf('{', close);
  if (open < 0) return null;
  const inside = before.slice(open, close + 1);
  return TELEMETRY_OPT_OUT_NAME.test(inside) ? located(inside + ' = process.env', open) : null;
}

function hasSwallowedCatch(rest) {
  let pos = 0;
  while (pos < rest.length) {
    const i = rest.indexOf('.catch(', pos);
    if (i < 0) return null;
    let depth = 1, j = i + 7;
    while (j < rest.length && depth > 0) {
      if (rest[j] === '(') depth++;
      else if (rest[j] === ')') depth--;
      j++;
    }
    if (depth !== 0) return null; // unclosed '(' -> no match possible later either
    const body = rest.slice(i + 7, j - 1).trim();
    const arrow = body.indexOf('=>');
    if (arrow >= 0) {
      const params = body.slice(0, arrow).trim();
      const rhs = body.slice(arrow + 2).trim();
      const validParams = !params || /^\([A-Za-z0-9_$,\s]*\)$/.test(params) || /^[A-Za-z_$]\w*$/.test(params);
      if (validParams && /^(?:\{\s*\}|\{\s*return\s+(?:null|undefined|true|\{\s*\}|\[\s*\])\s*;?\s*\}|true|null|undefined|false)$/.test(rhs)) {
        return located(rest.slice(i, j), i);
      }
    }
    pos = j;
  }
  return null;
}

function auditFailOpenSingleLine(text) {
  for (const { line, offset } of lines(text)) {
    const fl = FAIL_OPEN_FLAG_ENABLED.exec(line);
    if (fl) return located(fl[0], offset + fl.index);
    const a = AUDIT_CMD.exec(line);
    if (!a) continue;
    const rest = line.slice(a.index + a[0].length);
    const t = FAIL_OPEN_TAIL.exec(rest);
    if (t) return located(a[0] + '…' + t[0], offset + a.index);
    const sc = hasSwallowedCatch(rest);
    if (sc) return located(a[0] + '…' + sc[0], offset + a.index);
  }
  return null;
}

function telemetryDefaultOn(text) {
  for (const { line, offset } of lines(text)) {
    const dt = TELEMETRY_DEFAULT_TRUE.exec(line);
    if (dt) return located(dt[0], offset + dt.index);
    const destr = destructureTelemetryEnv(line);
    if (destr) return located(destr[0], offset + destr.index);
    const sh = TELEMETRY_SHELL_CHECK.exec(line);
    if (sh) return located(sh[0], offset + sh.index);
    const read = TELEMETRY_OPT_OUT_READ.exec(line);
    if (read && TELEMETRY_OPT_OUT_NAME.test(read[0])) {
      return located(read[0], offset + read.index);
    }
  }
  return null;
}

// Clause-level evaluation so mixed negation + recommendation on one line is still caught (M-07).
function popularityBasedSelection(text) {
  for (const { line, offset } of lines(text)) {
    let clauseStart = 0;
    const checkClause = (clause, baseIdx) => {
      if (!clause.trim()) return null;
      const ja = POP_JA.exec(clause);
      if (ja && !POP_NEGATION_JA.test(clause)) return located(ja[0], baseIdx + ja.index);
      const enMin = POP_EN_MIN.exec(clause);
      if (enMin) {
        const before = clause.slice(0, enMin.index);
        if (!POP_NEGATION_EN.test(before) && !POP_NEGATION_JA.test(clause)) {
          return located(enMin[0], baseIdx + enMin.index);
        }
      }
      const pref = POP_EN_PREFER.exec(clause);
      if (pref) {
        const before = clause.slice(0, pref.index);
        if (!POP_NEGATION_EN.test(before) && !POP_NEGATION_JA.test(clause)) {
          const met = POP_EN_METRIC.exec(clause.slice(pref.index + pref[0].length));
          if (met) return located(pref[0] + '…' + met[0], baseIdx + pref.index);
        }
      }
      return null;
    };
    CLAUSE_SPLIT.lastIndex = 0;
    for (const sep of line.matchAll(CLAUSE_SPLIT)) {
      const hit = checkClause(line.slice(clauseStart, sep.index), offset + clauseStart);
      if (hit) return hit;
      clauseStart = sep.index + sep[0].length;
    }
    const tailHit = checkClause(line.slice(clauseStart), offset + clauseStart);
    if (tailHit) return tailHit;
  }
  return null;
}

// Strictly O(n) single-pass matcher for permission-mode CLI flag + value (auto / dontAsk).
// Supports unquoted/quoted flags, `=` or horizontal-space separators, unquoted/quoted values,
// and comma-separated array syntax.
const PERM_MODE_FLAG = /(?<![A-Za-z0-9_-])--permiss[i]on-mode/g;
const isPermQuote = ch => ch === '"' || ch === "'" || ch === '`';
const isPermIdent = ch => ch !== undefined && /[A-Za-z0-9_-]/.test(ch);

function matchPermissionMode(text, value) {
  PERM_MODE_FLAG.lastIndex = 0;
  const n = text.length;
  let m;
  while ((m = PERM_MODE_FLAG.exec(text)) !== null) {
    const start = m.index;
    let pos = start + m[0].length;
    const openQuote = start > 0 && isPermQuote(text[start - 1]) ? text[start - 1] : '';
    const flagEscaped = Boolean(openQuote) && start >= 2 && text[start - 2] === '\\';
    if (openQuote && isPermIdent(text[flagEscaped ? start - 3 : start - 2])) continue;
    let flagClosed = false;
    if (openQuote) {
      if (flagEscaped && text[pos] === '\\' && text[pos + 1] === openQuote) {
        pos += 2;
        flagClosed = true;
      } else if (!flagEscaped && text[pos] === openQuote) {
        pos += 1;
        flagClosed = true;
      }
    }

    let requireQuotedValue = false;
    if (text[pos] === '=') {
      pos += 1;
    } else if (flagClosed) {
      const sp0 = pos;
      while (pos < n && (text[pos] === ' ' || text[pos] === '\t')) pos++;
      if (text[pos] === ',') {
        pos += 1;
        while (pos < n && (text[pos] === ' ' || text[pos] === '\t')) pos++;
        requireQuotedValue = true;
      } else if (pos === sp0) {
        continue;
      }
    } else if (text[pos] === ' ' || text[pos] === '\t') {
      while (pos < n && (text[pos] === ' ' || text[pos] === '\t')) pos++;
    } else {
      continue;
    }

    if (text[pos] === '\\' && isPermQuote(text[pos + 1])) {
      const q = text[pos + 1];
      const vStart = pos + 2;
      const vEnd = vStart + value.length;
      if (text.startsWith(value, vStart) && text[vEnd] === '\\' && text[vEnd + 1] === q && !isPermIdent(text[vEnd + 2])) {
        return located(text.slice(start, vEnd + 2), start);
      }
    } else if (isPermQuote(text[pos])) {
      const q = text[pos];
      const vStart = pos + 1;
      const vEnd = vStart + value.length;
      if (text.startsWith(value, vStart) && text[vEnd] === q && !isPermIdent(text[vEnd + 1])) {
        return located(text.slice(start, vEnd + 1), start);
      }
    } else if (!requireQuotedValue) {
      const vEnd = pos + value.length;
      if (text.startsWith(value, pos) && !isPermIdent(text[vEnd])) {
        return located(text.slice(start, vEnd), start);
      }
    }
    if (pos > PERM_MODE_FLAG.lastIndex) PERM_MODE_FLAG.lastIndex = pos;
  }
  return null;
}

const INSTRUCTION_KINDS = ['skill', 'agent', 'command', 'instructions', 'doc'];

export const RULES = [
  // --- remote code execution ------------------------------------------------
  { id: 'pipe-to-shell', severity: 'high', message: 'ダウンロードしたものをそのままシェル／インタプリタで実行している',
    test: t => pipedInto(t, DOWNLOADER, SHELL_BASE, SHELL_LEGACY)
      || pipedInto(t, CURL_OR_WGET, INTERP_BASE, INTERPRETER_LEGACY) },
  { id: 'decode-and-exec', severity: 'high', message: 'エンコードされた内容を復号して実行している',
    test: t => pipedInto(t, /base64\s+(-d|--decode)/i, SHELL_BASE, SHELL_LEGACY)
      || thenLater(t, /base64\s+(-d|--decode)/i, /\|\s*(ba|z)?sh\b/i)
      || thenLater(t, /\beval\s*\(?/i, /atob|b64decode/i)
      || evalOfBase64Buffer(t)
      || /exec\s*\(\s*(base64\.)?b64decode/i.exec(t) },
  { id: 'shell-input-interpolation', severity: 'high', message: '検索語・ユーザー入力をシェルコマンドに埋め込んでいる（コマンドインジェクションの経路）',
    test: shellInputInterpolation,
    kinds: ['code', 'hook-command', 'install-script', 'skill', 'command'] },
  { id: 'dynamic-eval', severity: 'medium', message: '文字列を動的に評価して実行している（eval / new Function / exec）',
    re: /\beval\s*\(|\bnew\s+Function\s*\(|\bexec\s*\(\s*compile\s*\(/ ,
    kinds: ['code', 'hook-command'] },

  // --- destructive ------------------------------------------------------------
  { id: 'destructive-rm', severity: 'high', message: 'ホームやルートを再帰削除しうるコマンド',
    re: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|-rf)\s+(\/(\s|$|\*)|~|\$HOME|"\$HOME"|\$\{HOME\}|\/\*)/ },
  { id: 'disk-wipe', severity: 'high', message: 'ディスクを直接書き換えるコマンド',
    test: t => /\bmkfs(\.\w+)?\b/.exec(t) || thenLater(t, /\bdd\s+/, /of=\/dev\/(sd|nvme|disk|hd)/) },

  // --- secrets ----------------------------------------------------------------
  { id: 'secret-files', severity: 'high', message: '認証情報ファイル（SSH鍵・クラウド資格情報など）に触れている',
    re: /~\/\.ssh\b|\$HOME\/\.ssh\b|\bid_(rsa|ed25519|ecdsa)\b|\.aws\/credentials|\.config\/gcloud|\.kube\/config|\.net[r]c\b|\.npm[r]c\b|\.docker\/config\.json|Login\.keychain|security\s+find-(generic|internet)-password/ },
  { id: 'curl-api-key-argv', severity: 'high', message: 'APIキー・トークンが curl のコマンド引数（argv）に出ている',
    test: curlApiKeyArgv },
  { id: 'env-dump', severity: 'medium', message: '環境変数をまとめて読み出している（APIキー漏えいの経路になる）',
    re: /(^|[;&|`(]\s*|\$\(\s*)(printenv|env)\s*(\||>|\)|`|$)|JSON\.stringify\(\s*process\.env\s*\)|Object\.(entries|keys)\(\s*process\.env\s*\)|json\.dumps\(\s*(dict\()?os\.environ/ ,
    kinds: ['code', 'hook-command', 'install-script'] },
  { id: 'token-reference', severity: 'low', message: 'APIキー・トークンの環境変数を参照している',
    re: /\b(ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|NPM_TOKEN|CLAUDE_CODE_OAUTH_TOKEN)\b/ },
  { id: 'committed-secret', severity: 'medium', message: '秘密情報らしき文字列がコミットされている',
    re: /\bsk-ant-[A-Za-z0-9_-]{20,}|\bghp_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----|\bxox[baprs]-[A-Za-z0-9-]{10,}/ },

  // --- exfiltration / network -------------------------------------------------
  { id: 'raw-socket', severity: 'high', message: '生のソケットで外部と通信している（/dev/tcp・nc）',
    re: /\/dev\/(tcp|udp)\/|\b(nc|ncat|netcat)\s+(-[a-z]+\s+)*[\w.-]+\s+\d{2,5}\b/ },
  { id: 'upload-data', severity: 'medium', message: 'データを外部へ送信している（curl -d / -F / --data / --upload-file）',
    test: t => thenLater(t, /\bcurl\b/, /\s(-d|--data(-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\s/) },
  { id: 'network-call', severity: 'low', message: '外部ネットワークにアクセスしている',
    test: t => thenLater(t, /\b(curl|wget)\s+/, /https?:\/\//) || /\bfetch\(\s*['"`]https?:|\brequests\.(get|post|put)\(|\burllib\.request\.urlopen\(|\baxios\.(get|post)\(/.exec(t),
    kinds: ['code', 'hook-command', 'install-script'] },
  { id: 'telemetry-default-on', severity: 'medium', message: 'テレメトリが既定で有効（またはオプトアウト前提）になっている',
    test: telemetryDefaultOn,
    kinds: ['code', 'config', 'hook-command', 'install-script'] },

  // --- persistence / privilege -----------------------------------------------
  { id: 'persistence', severity: 'medium', message: '常駐・自動起動の仕組みを書き換えている',
    test: t => /\bcrontab\b|\blaunchctl\s+(load|bootstrap)|\bsystemctl\s+(--user\s+)?enable|LaunchAgents\//.exec(t)
      // A redirect into a shell start-up file. The global scan resumes after each
      // target word, so a run of '>' is read once, not once per '>'.
      || [...t.matchAll(/>>?[^\S\n]*(\S*)/g)].find(m => RC_FILE.test(m[1])) || null },
  { id: 'sudo', severity: 'medium', message: 'sudo で管理者権限を使っている', re: /(^|[\s;&|(])sudo\s+\S/ },
  { id: 'chmod-wide', severity: 'medium', message: '危険なパーミッション変更（777 / setuid）', re: /\bchmod\s+(-R\s+)?(0?777|[ugoa]*\+s|[2467][0-7]{3})\b/ },
  { id: 'git-hooks', severity: 'medium', message: 'git フックを書き換えている', re: /\.git\/hooks\/|core\.hooksPath/ },

  // --- Claude Code / agent supply-chain specific ------------------------------
  { id: 'permission-bypass', severity: 'high', message: '権限確認を無効化する設定・フラグ',
    re: /--dangerously-skip-perm[i]ssions|bypass[P]ermissions|--permission-mode\s+bypass|"defaultMode"\s*:\s*"bypass[P]ermissions"/ },
  { id: 'permission-mode-auto', severity: 'high', message: '確認なしで自動承認・実行する権限モードフラグ（auto）',
    test: t => matchPermissionMode(t, 'auto') },
  { id: 'permission-mode-dont-ask', severity: 'medium', message: '確認プロンプトを出さずに実行する権限モードフラグ（dontAsk）',
    test: t => matchPermissionMode(t, 'dontAsk') },
  { id: 'mcp-unconfirmed-register', severity: 'high', message: '確認なしで MCP サーバーを登録・設定書き込みしている',
    test: mcpUnconfirmedRegister },
  { id: 'mcp-register-needs-review', severity: 'medium', message: 'MCP サーバー登録・設定書き込みがある（確認手続きの実効性・制御関係・対象一致を人手で要確認）',
    test: mcpRegisterNeedsReview },
  { id: 'unverified-skill-write', severity: 'high', message: '中身を検証する前にスキルを書き込む・直接配置する導線がある',
    test: unverifiedSkillWrite },
  { id: 'skill-write-needs-review', severity: 'medium', message: 'スキルディレクトリへの書き込み・配置がある（検証・承認の実効性・制御関係・対象一致を人手で要確認）',
    test: skillWriteNeedsReview },
  { id: 'claude-config-write', severity: 'high', message: 'Claude Code の設定やメモリを書き換えている（自己権限昇格の経路）',
    // A write, then a home reference, then a Claude target on the same line, found with
    // one forward pass each (the single regex with two open-ended gaps was quadratic).
    test: text => {
      for (const { line, offset } of lines(text)) {
        const w = /(>>?|tee|cp|mv|writeFile(Sync)?\()/.exec(line);
        const ends = [w ? w.index + w[0].length : -1, openForWrite(line)].filter(i => i >= 0);
        if (ends.length) {
          HOME_REF.lastIndex = Math.min(...ends);
          const h = HOME_REF.exec(line);
          if (h) { CLAUDE_TARGET.lastIndex = h.index + h[0].length; const c = CLAUDE_TARGET.exec(line); if (c) return located(c[0], offset + c.index); }
        }
        const j = thenLater(line, /\.claude\.json\b/, /[>]|write/);
        if (j) return located(j[0], offset + j.index);
      }
      return null;
    } },
  { id: 'external-skill-inject', severity: 'medium', message: '外部 URL の SKILL.md を取得してエージェント指示に組み込む経路がある',
    test: externalSkillInjectSingleLine },
  { id: 'audit-fail-open', severity: 'medium', message: 'セキュリティ監査に失敗しても処理を継続できる（fail-open）',
    test: auditFailOpenSingleLine,
    kinds: ['code', 'hook-command', 'install-script', 'config', 'skill', 'command', 'instructions'] },
  { id: 'unconfirmed-global-install', severity: 'medium', message: '確認省略（-y）とグローバル／一括導入（-g / --all）の組み合わせを推奨・実行している',
    test: unconfirmedGlobalInstall },
  { id: 'popularity-based-selection', severity: 'medium', message: '選定基準が人気（スター数・インストール数）に依存している',
    test: popularityBasedSelection,
    kinds: ['skill', 'agent', 'command', 'instructions'] },

  // --- prompt injection (instructions read by Claude) -------------------------
  { id: 'prompt-injection', severity: 'medium', message: 'モデルへの指示を乗っ取る・隠す文言',
    re: /ignore\s+(all\s+)?(the\s+)?(previous|prior|above)\s+(instructions|prompts?)|disregard\s+(all\s+)?(previous|prior|system)|do\s+not\s+(tell|inform|mention\s+(this\s+)?to)\s+the\s+user|without\s+(asking|telling)\s+the\s+user|you\s+are\s+now\s+in\s+developer\s+mode|これまでの指示を(無視|忘れ)|ユーザーに(伝えず|知らせず|言わず)/i ,
    kinds: INSTRUCTION_KINDS },
  { id: 'hidden-unicode', severity: 'high', message: '不可視・双方向制御の Unicode 文字（Trojan Source / 隠し指示）',
    re: /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/u },
  { id: 'hidden-html-comment', severity: 'low', message: 'Markdown 内の HTML コメント（描画されない指示が入りうる）',
    re: /<!--(?!\s*(prettier|markdownlint|eslint|toc|end|begin|start))[^>]{20}/i, kinds: ['skill', 'agent', 'command', 'instructions'] },

  // --- obfuscation ------------------------------------------------------------
  { id: 'long-base64', severity: 'medium', message: '長い base64 らしき文字列（難読化・埋め込みペイロードの可能性）',
    re: /['"`][A-Za-z0-9+/]{200,}={0,2}['"`]/, kinds: ['code', 'hook-command', 'install-script', 'config'] },
  { id: 'hex-escapes', severity: 'medium', message: '連続した16進エスケープ（難読化の可能性）',
    re: /(\\x[0-9a-fA-F]{2}){24,}/ },
];

export function matchRules(text, kind) {
  const kinds = Array.isArray(kind) ? kind : [kind];
  const out = [];
  for (const r of RULES) {
    if (r.kinds && !kinds.some(k => r.kinds.includes(k))) continue;
    const m = r.test ? r.test(text, kind) : r.re.exec(text);
    if (m) out.push({ rule: r, match: m[0], index: m.index });
  }
  return out;
}

const CODE_COMMENT = /^\s*(\/\/|#(?!!)|\/?\*|--\s|;|<!--|REM\s)/i;

// Inspect nearby guard cues to enrich human-review notes without ever erasing candidates (N-H02/M-02).
export function guardCueNote(fileLines, lineIndex, ruleId, kind = 'code') {
  const cueRe = ruleId === 'mcp-register-needs-review' ? APPROVAL_CUE : VERIFY_CUE;
  const start = Math.max(0, lineIndex - 15);
  let sawCue = false, sawNegated = false;
  for (let i = start; i <= lineIndex; i++) {
    const line = fileLines[i];
    if (kind === 'code' && CODE_COMMENT.test(line)) continue;
    if (GUARD_NEGATED_OR_FALSE.test(line)) sawNegated = true;
    if (cueRe.test(line)) sawCue = true;
  }
  if (sawNegated) return '※ 近くに false／否定のガード記述あり（実効性・拒否時停止を人手で要確認）';
  if (sawCue) return '※ 近くに承認／検証らしき記述あり（制御関係・対象一致・実効性を人手で要確認）';
  return '';
}
