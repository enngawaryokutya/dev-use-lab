// SPDX-License-Identifier: MIT
// Output-only secret redaction layer (Markdown & JSON).
// Pattern matching in audit() runs on raw text; this layer masks sensitive
// values only when building output (snippets, messages, hooks, MCP args/URLs,
// install scripts, permission rules, plugins, skills/agents/commands, details).
// Every pass is strictly linear O(n) and idempotent.

export const REDACTED = '[REDACTED]';

// Only pure variable references with NO default value (`:-`, `:=`, `-`, `=`) are kept.
const ENV_PLACEHOLDER = /^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$/;
// End-anchored pure literals and pure env-var lookups only (never `trueSecret` or `process.env.X||'secret'`).
const PURE_LITERAL_SKIP = /^(?:\[REDACTED\]|true|false|null|undefined)$/i;
const PURE_ENV_LOOKUP = /^(?:process\.env(?:\.[A-Za-z_][A-Za-z0-9_]*|\['[A-Za-z_][A-Za-z0-9_]*'\]|\["[A-Za-z_][A-Za-z0-9_]*"\])|import\.meta\.env\.[A-Za-z_][A-Za-z0-9_]*|os\.environ(?:\.get)?\(['"][A-Za-z_][A-Za-z0-9_]*['"]\)|os\.environ\[['"][A-Za-z_][A-Za-z0-9_]*['"]\]|Deno\.env\.get\(['"][A-Za-z_][A-Za-z0-9_]*['"]\)|ENV\[['"][A-Za-z_][A-Za-z0-9_]*['"]\])$/;

const SENSITIVE_QUERY_KEY = /^(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|bearer[_-]?token|token|secret|secret[_-]?key|client[_-]?secret|password|passwd|pwd|key|auth|sig|signature|x-amz-credential|x-amz-signature|x-amz-security-token)$/i;

// Character-class brackets avoid triggering self-audit committed-secret patterns on this file.
const TOKEN_PATTERNS = [
  [/\bsk-[a]nt-[A-Za-z0-9_-]{16,}/g, 'sk-ant-' + REDACTED],
  [/\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}/g, 'sk-' + REDACTED],
  [/\b(gh[pousr]_)([A-Za-z0-9_]{16,})/g, '$1' + REDACTED],
  [/\bgithub_[p]at_[A-Za-z0-9_]{16,}/g, 'github_pat_' + REDACTED],
  [/\bA[K]IA[0-9A-Z]{16}\b/g, 'AKIA' + REDACTED],
  [/\bA[I]za[0-9A-Za-z_-]{20,}/g, 'AIza' + REDACTED],
  [/\b(x[o]x[baprs]-)([A-Za-z0-9-]{10,})/g, '$1' + REDACTED],
  [/\bey[J][A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, REDACTED],
];

// Head matchers for linear single-pass scanners (zero catastrophic backtracking).
const AUTH_HEADER_HEAD_RE = /(?:(?:-H[ \t]*)?(\\"|["'])|(?:-H)|\b)Author[i]zation(\\"|["'])?[ \t]*:[ \t]*/gi;
const AUTH_SCHEME_RE = /^(?:Bearer|Token|Basic|ApiKey|Digest)[ \t]+/i;
const API_HEADER_HEAD_RE = /(?:(?:-H[ \t]*)?(\\"|["'])|(?:-H)|\b)(?:x-api-[k]ey|api-[k]ey|x-auth-[t]oken|private-[t]oken|x-access-[t]oken)(\\"|["'])?[ \t]*:[ \t]*/gi;
const KV_SECRET_HEAD_RE = /(?:(?:-[dF])|\b)(?:api[_-]?key|apikey|secret[_-]?key|secretkey|access[_-]?token|accesstoken|auth[_-]?token|authtoken|refresh[_-]?token|refreshtoken|bearer[_-]?token|bearertoken|client[_-]?secret|clientsecret|private[_-]?key|privatekey|github[_-]?token|githubtoken|gh[_-]?token|ghtoken|npm[_-]?token|npmtoken|openai[_-]?api[_-]?key|openaiapikey|anthropic[_-]?api[_-]?key|anthropicapikey|aws[_-]?secret[_-]?access[_-]?key|awssecretaccesskey|password|passwd|secret|token)\b(?:\\"|["'])?[ \t]*[:=][ \t]*/gi;
const CLI_SECRET_FLAG_HEAD_RE = /(?:^|[\s'"`(])--?(?:oauth2-bearer|api[_-]?key|auth[_-]?token|access[_-]?token|token|secret|password)(?:=|[ \t]+)/gi;
const ENV_FALLBACK_HEAD_RE = /(?:process\.env(?:\.[A-Za-z_]\w*|\[\s*['"][\w-]+['"]\s*\])|import\.meta\.env\.[A-Za-z_]\w*|os\.(?:environ(?:\.get)?|getenv)\(\s*['"][\w-]+['"]\s*\)|Deno\.env\.get\(\s*['"][\w-]+['"]\s*\))\s*(?:\|\||\?\?|\bor\b)\s*/gi;
const PY_ENV_CALL_HEAD_RE = /os\.(?:environ\.get|getenv)\(/gi;
const PY_ENV_SENSITIVE_KEY_RE = /KEY|TOKEN|SECRET|PASS/i;
const USER_FLAG_HEAD_RE = /(?:^|[\s'"`(])(?:-[fsSLkviIgNq46G]*[uU](?:=|\s|(?=[^\s-]))|--(?:proxy-)?user(?:=|\s))/g;
const PEM_HEADER_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE [K]EY-----/g;

const HEADER_UNQUOTED_STOP = /[\s'"`,;}\]\\]/;
const KV_UNQUOTED_STOP = /[\s'"`,;&)}\]\\{]/;
const CLI_UNQUOTED_STOP = /[\s'"`,;&)}\]\\]/;

function shouldKeepValue(val) {
  if (!val || val === REDACTED) return true;
  if (/^\[REDACTED\](?:\r?\n\[REDACTED\])*$/.test(val)) return true;
  if (PURE_LITERAL_SKIP.test(val)) return true;
  if (ENV_PLACEHOLDER.test(val)) return true;
  if (PURE_ENV_LOOKUP.test(val)) return true;
  return false;
}

/** Replaces span `[start, end)` with `[REDACTED]`, preserving exact line count when `preserveLines` is set. */
function maskValue(s, start, end, preserveLines) {
  if (!preserveLines) return REDACTED;
  let nl = 0;
  for (let i = start; i < end; i++) if (s.charCodeAt(i) === 10) nl++;
  return nl === 0 ? REDACTED : REDACTED + ('\n' + REDACTED).repeat(nl);
}

/**
 * Scans the body of a quoted string starting at `valStart` for delimiter `q`
 * (`"`, `'`, `` ` ``, `"""`, `'''`, or `\"`).
 * Handles backslash escapes (`\"`, `\'`, `\\`, `\\\"`, `\\\n`) and multiline values
 * unless `stopAtEol` is true. Strictly O(n).
 */
function scanQuotedBody(s, valStart, q, stopAtEol = false) {
  let j = valStart;
  if (q === '"""' || q === "'''") {
    while (j < s.length && (!stopAtEol || (s[j] !== '\n' && s[j] !== '\r'))) {
      if (s[j] === '\\' && j + 1 < s.length && (!stopAtEol || (s[j + 1] !== '\n' && s[j + 1] !== '\r'))) {
        j += 2;
        continue;
      }
      if (s.startsWith(q, j)) return { valStart, valEnd: j, afterEnd: j + 3, closed: true };
      j++;
    }
    return { valStart, valEnd: j, afterEnd: j, closed: false };
  }
  if (q === '\\"') {
    while (j < s.length && (!stopAtEol || (s[j] !== '\n' && s[j] !== '\r'))) {
      if (s[j] === '\\') {
        let bs = 0;
        while (j + bs < s.length && s[j + bs] === '\\') bs++;
        if (j + bs < s.length && s[j + bs] === '"') {
          if (bs % 4 === 1) return { valStart, valEnd: j + bs - 1, afterEnd: j + bs + 1, closed: true };
          if (bs % 2 === 0) return { valStart, valEnd: j + bs, afterEnd: j + bs, closed: false };
          j += bs + 1;
          continue;
        }
        j += bs;
        continue;
      }
      if (s[j] === '"') return { valStart, valEnd: j, afterEnd: j, closed: false };
      j++;
    }
    return { valStart, valEnd: j, afterEnd: j, closed: false };
  }
  while (j < s.length && (!stopAtEol || (s[j] !== '\n' && s[j] !== '\r'))) {
    if (s[j] === '\\' && j + 1 < s.length && (!stopAtEol || (s[j + 1] !== '\n' && s[j + 1] !== '\r'))) {
      j += 2;
      continue;
    }
    if (s[j] === q) return { valStart, valEnd: j, afterEnd: j + 1, closed: true };
    j++;
  }
  return { valStart, valEnd: j, afterEnd: j, closed: false };
}

/** Detects opening quote (`"""`, `'''`, `\"`, `"`, `'`, `` ` ``) at `idx` and scans its body linearly. */
function scanQuotedAt(s, idx, allowEscaped = true, stopAtEol = false) {
  if (s.startsWith('"""', idx)) return scanQuotedBody(s, idx + 3, '"""', stopAtEol);
  if (s.startsWith("'''", idx)) return scanQuotedBody(s, idx + 3, "'''", stopAtEol);
  if (allowEscaped && s[idx] === '\\' && s[idx + 1] === '"') return scanQuotedBody(s, idx + 2, '\\"', stopAtEol);
  const ch = s[idx];
  if (ch === '"' || ch === "'" || ch === '`') return scanQuotedBody(s, idx + 1, ch, stopAtEol);
  return null;
}

/** Scans an unquoted value starting at `startIdx`, keeping `[REDACTED]` and `${...}` atomic. */
function scanUnquoted(s, startIdx, stopRe) {
  if (s.startsWith(REDACTED, startIdx)) {
    return { valStart: startIdx, valEnd: startIdx + REDACTED.length, afterEnd: startIdx + REDACTED.length };
  }
  if (s.startsWith('${', startIdx)) {
    let j = startIdx + 2;
    while (j < s.length && s[j] !== '}' && s[j] !== '\n' && s[j] !== '\r' && s[j] !== '"' && s[j] !== "'" && s[j] !== '`') j++;
    const end = s[j] === '}' ? j + 1 : j;
    return { valStart: startIdx, valEnd: end, afterEnd: end };
  }
  let j = startIdx;
  while (j < s.length && !stopRe.test(s[j])) j++;
  return { valStart: startIdx, valEnd: j, afterEnd: j };
}

/** Linear single-pass PEM private key block redaction (visits every character at most once). */
function redactPemBlocks(s, preserveLines = false) {
  let out = '';
  let pos = 0;
  let endCursor = 0;
  let cachedEnd = null; // { start, close } | false
  const nextPrivateEnd = from => {
    if (cachedEnd === false) return null;
    if (cachedEnd && cachedEnd.start >= from) return cachedEnd;
    let cur = Math.max(from, endCursor);
    while (cur < s.length) {
      const m = s.indexOf('-----END ', cur);
      if (m < 0) { cachedEnd = false; endCursor = s.length; return null; }
      const c = s.indexOf('-----', m + 9);
      if (c < 0) { cachedEnd = false; endCursor = s.length; return null; }
      endCursor = c + 5;
      if (s.slice(m, c + 5).includes('PRIVATE KEY')) {
        cachedEnd = { start: m, close: c + 5 };
        return cachedEnd;
      }
      cur = c + 5;
    }
    cachedEnd = false;
    return null;
  };
  while (pos < s.length) {
    const start = s.indexOf('-----BEGIN ', pos);
    if (start < 0) { out += s.slice(pos); break; }
    const headerEnd = s.indexOf('-----', start + 11);
    if (headerEnd < 0) { out += s.slice(pos); break; }
    const header = s.slice(start, headerEnd + 5);
    if (!header.includes('PRIVATE KEY')) {
      out += s.slice(pos, headerEnd + 5);
      pos = headerEnd + 5;
      continue;
    }
    out += s.slice(pos, start);
    const found = nextPrivateEnd(headerEnd + 5);
    if (found) {
      out += maskValue(s, start, found.close, preserveLines);
      pos = found.close;
      continue;
    }
    // No matching END PRIVATE KEY (unclosed key or END cut off by excerpt boundary):
    // mask from BEGIN through the end of the text/excerpt so no key body remains.
    out += maskValue(s, start, s.length, preserveLines);
    pos = s.length;
    break;
  }
  return out.replace(PEM_HEADER_RE, REDACTED);
}

/** Masks userinfo password and sensitive query parameters in a single URL string. Linear O(n). */
export function redactUrl(url) {
  if (typeof url !== 'string' || !url) return url;
  const schemeEnd = url.indexOf('://');
  if (schemeEnd < 0) return redactText(url);

  const authStart = schemeEnd + 3;
  let authEnd = url.length;
  for (let i = authStart; i < url.length; i++) {
    const ch = url[i];
    if (ch === '/' || ch === '?' || ch === '#') { authEnd = i; break; }
  }

  let authority = url.slice(authStart, authEnd);
  const atIdx = authority.lastIndexOf('@');
  if (atIdx >= 0) {
    const userinfo = authority.slice(0, atIdx);
    const host = authority.slice(atIdx + 1);
    const colon = userinfo.indexOf(':');
    if (colon >= 0) {
      const user = userinfo.slice(0, colon);
      const pass = userinfo.slice(colon + 1);
      authority = `${user}:${shouldKeepValue(pass) ? pass : REDACTED}@${host}`;
    } else if (!shouldKeepValue(userinfo)) {
      authority = `${REDACTED}@${host}`;
    }
  }

  const rest = url.slice(authEnd);
  const qIdx = rest.indexOf('?');
  let pathAndQuery = rest;
  if (qIdx >= 0) {
    const hashIdx = rest.indexOf('#', qIdx + 1);
    const pathPart = rest.slice(0, qIdx + 1);
    const queryPart = hashIdx >= 0 ? rest.slice(qIdx + 1, hashIdx) : rest.slice(qIdx + 1);
    const hashPart = hashIdx >= 0 ? rest.slice(hashIdx) : '';
    const maskedPairs = queryPart.split('&').map(pair => {
      const eq = pair.indexOf('=');
      if (eq < 0) return pair;
      const k = pair.slice(0, eq);
      const v = pair.slice(eq + 1);
      if (SENSITIVE_QUERY_KEY.test(k) && !shouldKeepValue(v)) return `${k}=${REDACTED}`;
      return pair;
    });
    pathAndQuery = pathPart + maskedPairs.join('&') + hashPart;
  }

  const rebuilt = url.slice(0, authStart) + authority + pathAndQuery;
  return applyTokenPatterns(rebuilt);
}

/** Linear single-pass URL scanner inside arbitrary text. */
function redactUrlsInText(s) {
  let out = '';
  let pos = 0;
  while (pos < s.length) {
    const idx = s.indexOf('://', pos);
    if (idx < 0) { out += s.slice(pos); break; }
    // Walk back over scheme characters (max 16 chars, e.g. https, wss, postgresql).
    let start = idx;
    let steps = 0;
    while (start > pos && steps < 16 && /[A-Za-z0-9+.-]/.test(s[start - 1])) { start--; steps++; }
    if (start === idx) { out += s.slice(pos, idx + 3); pos = idx + 3; continue; }
    let end = idx + 3;
    while (end < s.length) {
      if (s.startsWith(REDACTED, end)) { end += REDACTED.length; continue; }
      if (/[\s'"`<>)\]}\\]/.test(s[end])) break;
      end++;
    }
    out += s.slice(pos, start) + redactUrl(s.slice(start, end));
    pos = end;
  }
  return out;
}

/** Linear single-pass redaction for `-u user:pass` / `--user=user:pass` / `-U "user:pass"`. */
function redactUserFlags(s, preserveLines = false) {
  USER_FLAG_HEAD_RE.lastIndex = 0;
  let out = '';
  let lastOut = 0;
  let m;
  while ((m = USER_FLAG_HEAD_RE.exec(s)) !== null) {
    let i = m.index + m[0].length;
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i++;
    if (i >= s.length) break;
    const quoted = scanQuotedAt(s, i, true);
    const res = quoted || scanUnquoted(s, i, /[\s'"`]/);
    const val = s.slice(res.valStart, res.valEnd);
    const colon = val.indexOf(':');
    if (colon >= 0) {
      const user = val.slice(0, colon);
      const pass = val.slice(colon + 1);
      if (pass && !shouldKeepValue(pass)) {
        out += s.slice(lastOut, res.valStart) + user + ':' + maskValue(s, res.valStart + colon + 1, res.valEnd, preserveLines);
        lastOut = res.valEnd;
      }
    }
    USER_FLAG_HEAD_RE.lastIndex = Math.max(res.afterEnd, i);
  }
  return lastOut === 0 ? s : out + s.slice(lastOut);
}

/** Linear single-pass header redactor (supports outer-quoted `-H "Name: Val"`, JSON `"Name": "Val"`, and unquoted). */
function redactHeaderValues(s, headRe, skipAuthScheme, preserveLines = false) {
  headRe.lastIndex = 0;
  let out = '';
  let lastOut = 0;
  let m;
  while ((m = headRe.exec(s)) !== null) {
    const outerQ = m[1];
    const keyCloseQ = m[2];
    let i = m.index + m[0].length;
    if (i >= s.length) break;
    let res;
    if (outerQ && !keyCloseQ) {
      // Whole header is wrapped in outer quotes (e.g. `-H "Authorization: Bearer my secret; part2"`).
      if (skipAuthScheme) {
        const sm = AUTH_SCHEME_RE.exec(s.slice(i, i + 16));
        if (sm) i += sm[0].length;
      }
      res = scanQuotedBody(s, i, outerQ);
    } else {
      // Value itself may be quoted (`"..."`, `'...'`, `\"...\"`) or unquoted; auth scheme may sit inside or outside quotes.
      let valQ = null;
      if (s[i] === '\\' && s[i + 1] === '"') { valQ = '\\"'; i += 2; }
      else if (s[i] === '"' || s[i] === "'" || s[i] === '`') { valQ = s[i]; i += 1; }
      if (valQ) {
        if (skipAuthScheme) {
          const sm = AUTH_SCHEME_RE.exec(s.slice(i, i + 16));
          if (sm) i += sm[0].length;
        }
        res = scanQuotedBody(s, i, valQ);
      } else {
        if (skipAuthScheme) {
          const sm = AUTH_SCHEME_RE.exec(s.slice(i, i + 16));
          if (sm) i += sm[0].length;
        }
        const innerQ = scanQuotedAt(s, i, true);
        res = innerQ || scanUnquoted(s, i, HEADER_UNQUOTED_STOP);
      }
    }
    const val = s.slice(res.valStart, res.valEnd);
    if (val && !shouldKeepValue(val)) {
      out += s.slice(lastOut, res.valStart) + maskValue(s, res.valStart, res.valEnd, preserveLines);
      lastOut = res.valEnd;
    }
    headRe.lastIndex = Math.max(res.afterEnd, m.index + m[0].length);
  }
  return lastOut === 0 ? s : out + s.slice(lastOut);
}

/** Linear single-pass key/value or CLI flag redactor (supports quoted/escaped values with spaces & delimiters). */
function redactKeyOrFlagValues(s, headRe, unquotedStopRe, preserveLines = false) {
  headRe.lastIndex = 0;
  let out = '';
  let lastOut = 0;
  let m;
  while ((m = headRe.exec(s)) !== null) {
    const i = m.index + m[0].length;
    if (i >= s.length) break;
    const res = scanQuotedAt(s, i, true) || scanUnquoted(s, i, unquotedStopRe);
    const val = s.slice(res.valStart, res.valEnd);
    if (val && !shouldKeepValue(val)) {
      out += s.slice(lastOut, res.valStart) + maskValue(s, res.valStart, res.valEnd, preserveLines);
      lastOut = res.valEnd;
    }
    headRe.lastIndex = Math.max(res.afterEnd, i);
  }
  return lastOut === 0 ? s : out + s.slice(lastOut);
}

/** Linear single-pass redactor for JS/Python/Deno env-var fallback literals (e.g. `process.env.X || "secret"`). */
function redactEnvFallbacks(s, preserveLines = false) {
  ENV_FALLBACK_HEAD_RE.lastIndex = 0;
  let out = '';
  let lastOut = 0;
  let m;
  while ((m = ENV_FALLBACK_HEAD_RE.exec(s)) !== null) {
    const i = m.index + m[0].length;
    if (i >= s.length) break;
    const res = scanQuotedAt(s, i, false);
    if (!res) continue;
    const val = s.slice(res.valStart, res.valEnd);
    if (val && !shouldKeepValue(val)) {
      out += s.slice(lastOut, res.valStart) + maskValue(s, res.valStart, res.valEnd, preserveLines);
      lastOut = res.valEnd;
    }
    ENV_FALLBACK_HEAD_RE.lastIndex = Math.max(res.afterEnd, i);
  }
  return lastOut === 0 ? s : out + s.slice(lastOut);
}

function skipPyWsAndComments(s, pos) {
  let p = pos;
  while (p < s.length) {
    const ch = s[p];
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') { p++; continue; }
    if (ch === '#') {
      while (p < s.length && s[p] !== '\n' && s[p] !== '\r') p++;
      continue;
    }
    break;
  }
  return p;
}

function skipPyStringPrefix(s, pos) {
  const ch = s[pos];
  if ((ch === 'r' || ch === 'R' || ch === 'u' || ch === 'U' || ch === 'b' || ch === 'B')
    && (s[pos + 1] === '"' || s[pos + 1] === "'")) return pos + 1;
  return pos;
}

/**
 * Linear single-pass redactor for Python `os.getenv('API_KEY', 'default')` / `os.environ.get(...)`.
 * Handles multiline arguments, `#` comments, `key=`/`default=` keyword args, triple-quoted strings,
 * and implicit string concatenation. Uses monotonic `lastIndex` + per-quote unclosed-line cache
 * so worst-case inputs stay strictly O(n).
 */
function redactPyEnvDefaults(s, preserveLines = false) {
  PY_ENV_CALL_HEAD_RE.lastIndex = 0;
  let out = '';
  let lastOut = 0;
  const noCloseUntil = { '"': -1, "'": -1 };
  let m;
  while ((m = PY_ENV_CALL_HEAD_RE.exec(s)) !== null) {
    let i = skipPyWsAndComments(s, m.index + m[0].length);
    PY_ENV_CALL_HEAD_RE.lastIndex = Math.max(PY_ENV_CALL_HEAD_RE.lastIndex, i);
    if (s.startsWith('key', i)) {
      const eqPos = skipPyWsAndComments(s, i + 3);
      if (s[eqPos] === '=') {
        i = skipPyWsAndComments(s, eqPos + 1);
        PY_ENV_CALL_HEAD_RE.lastIndex = Math.max(PY_ENV_CALL_HEAD_RE.lastIndex, i);
      }
    }
    i = skipPyStringPrefix(s, i);
    const q = s[i];
    if (q !== '"' && q !== "'") continue;
    if (i < noCloseUntil[q]) continue;
    const arg1 = scanQuotedBody(s, i + 1, q, true);
    if (!arg1.closed) {
      noCloseUntil[q] = arg1.afterEnd;
      continue;
    }
    PY_ENV_CALL_HEAD_RE.lastIndex = Math.max(PY_ENV_CALL_HEAD_RE.lastIndex, arg1.afterEnd);
    if (!PY_ENV_SENSITIVE_KEY_RE.test(s.slice(arg1.valStart, arg1.valEnd))) continue;

    let j = skipPyWsAndComments(s, arg1.afterEnd);
    PY_ENV_CALL_HEAD_RE.lastIndex = Math.max(PY_ENV_CALL_HEAD_RE.lastIndex, j);
    if (s[j] !== ',') continue;
    j = skipPyWsAndComments(s, j + 1);
    PY_ENV_CALL_HEAD_RE.lastIndex = Math.max(PY_ENV_CALL_HEAD_RE.lastIndex, j);
    if (s.startsWith('default', j)) {
      const eqPos = skipPyWsAndComments(s, j + 7);
      if (s[eqPos] === '=') {
        j = skipPyWsAndComments(s, eqPos + 1);
        PY_ENV_CALL_HEAD_RE.lastIndex = Math.max(PY_ENV_CALL_HEAD_RE.lastIndex, j);
      }
    }
    j = skipPyStringPrefix(s, j);
    let cur = scanQuotedAt(s, j, false, false);
    if (!cur) continue;
    while (true) {
      const val = s.slice(cur.valStart, cur.valEnd);
      if (val && !shouldKeepValue(val)) {
        out += s.slice(lastOut, cur.valStart) + maskValue(s, cur.valStart, cur.valEnd, preserveLines);
        lastOut = cur.valEnd;
      }
      PY_ENV_CALL_HEAD_RE.lastIndex = Math.max(PY_ENV_CALL_HEAD_RE.lastIndex, cur.afterEnd);
      if (!cur.closed) break;
      const nextJ = skipPyWsAndComments(s, cur.afterEnd);
      PY_ENV_CALL_HEAD_RE.lastIndex = Math.max(PY_ENV_CALL_HEAD_RE.lastIndex, nextJ);
      const qPos = skipPyStringPrefix(s, nextJ);
      const nextLit = scanQuotedAt(s, qPos, false, false);
      if (!nextLit) break;
      cur = nextLit;
    }
  }
  return lastOut === 0 ? s : out + s.slice(lastOut);
}

function applyTokenPatterns(s) {
  let t = s;
  for (const [re, rep] of TOKEN_PATTERNS) t = t.replace(re, rep);
  return t;
}

/** Redacts secrets from arbitrary output text in linear time O(n). Idempotent. */
export function redactText(input, opts = {}) {
  if (input === null || input === undefined) return input;
  let s = String(input);
  if (!s) return s;
  const preserveLines = Boolean(opts && opts.preserveLines);
  s = redactPemBlocks(s, preserveLines);
  s = redactUrlsInText(s);
  s = redactUserFlags(s, preserveLines);
  s = redactEnvFallbacks(s, preserveLines);
  s = redactPyEnvDefaults(s, preserveLines);
  s = redactHeaderValues(s, AUTH_HEADER_HEAD_RE, true, preserveLines);
  s = redactHeaderValues(s, API_HEADER_HEAD_RE, false, preserveLines);
  s = redactKeyOrFlagValues(s, CLI_SECRET_FLAG_HEAD_RE, CLI_UNQUOTED_STOP, preserveLines);
  s = redactKeyOrFlagValues(s, KV_SECRET_HEAD_RE, KV_UNQUOTED_STOP, preserveLines);
  s = applyTokenPatterns(s);
  return s;
}

/**
 * Returns a redacted copy of an audit result object suitable for Markdown or JSON output.
 * Covers snippets, finding messages, hooks, MCP commands/args & URLs, install scripts,
 * permission rules, plugins/marketplace entries, skills/agents/commands, and parse/state details.
 */
export function redactReport(r) {
  if (!r || typeof r !== 'object') return r;
  const inv = r.inventory || {};
  return {
    ...r,
    meta: r.meta ? {
      ...r.meta,
      target: typeof r.meta.target === 'string' ? redactText(redactUrl(r.meta.target)) : r.meta.target,
    } : r.meta,
    findings: (r.findings || []).map(f => ({
      ...f,
      message: redactText(f.message),
      ...(f.snippet !== undefined ? { snippet: redactText(f.snippet) } : {}),
    })),
    inventory: {
      ...inv,
      skills: (inv.skills || []).map(s => ({ ...s, name: redactText(s.name), description: redactText(s.description), tools: redactText(s.tools) })),
      agents: (inv.agents || []).map(a => ({ ...a, name: redactText(a.name), description: redactText(a.description), tools: redactText(a.tools) })),
      commands: (inv.commands || []).map(c => ({ ...c, name: redactText(c.name), description: redactText(c.description), tools: redactText(c.tools) })),
      hooks: (inv.hooks || []).map(h => ({ ...h, event: redactText(h.event), matcher: redactText(h.matcher), command: redactText(h.command) })),
      mcp: (inv.mcp || []).map(s => ({
        ...s,
        name: redactText(s.name),
        command: s.command ? redactText(s.command) : s.command,
        url: s.url ? redactText(redactUrl(s.url)) : s.url,
      })),
      plugins: (inv.plugins || []).map(p => ({
        ...p,
        name: redactText(p.name),
        version: redactText(p.version),
        entries: (p.entries || []).map(e => ({
          ...e,
          name: redactText(e.name),
          source: typeof e.source === 'string' ? redactText(redactUrl(e.source)) : e.source,
        })),
      })),
      permissions: (inv.permissions || []).map(p => ({ ...p, rule: redactText(p.rule) })),
      installScripts: (inv.installScripts || []).map(s => ({ ...s, name: redactText(s.name), command: redactText(s.command) })),
      ...(inv.configJson ? { configJson: inv.configJson.map(c => (c.detail !== undefined ? { ...c, detail: redactText(c.detail) } : c)) } : {}),
      ...(inv.fileStates ? { fileStates: inv.fileStates.map(s => (s.detail !== undefined ? { ...s, detail: redactText(s.detail) } : s)) } : {}),
    },
  };
}
