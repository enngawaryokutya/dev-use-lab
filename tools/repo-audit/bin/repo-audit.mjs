#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Usage: repo-audit <path | git URL | gh:owner/repo> [--ref <branch>] [--format md|json]
//                   [--out <file>] [--fail-on high|medium|low|never] [--keep]
import { writeFileSync, mkdtempSync, rmSync, existsSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import { audit } from '../src/audit.mjs';
import { toMarkdown } from '../src/report.mjs';
import { rank } from '../src/rules.mjs';
import { jsonSafe } from '../src/sanitize.mjs';

const USAGE = 'usage: repo-audit <path | https://… .git | gh:owner/repo> [--ref <branch>] [--format md|json] [--out <file>] [--fail-on high|medium|low|never] [--keep]';

export function parseArgs(argv) {
  const o = { format: 'md', failOn: 'high', keep: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--format') o.format = argv[++i];
    else if (a === '--out') o.out = argv[++i];
    else if (a === '--ref') o.ref = argv[++i];
    else if (a === '--fail-on') o.failOn = argv[++i];
    else if (a === '--keep') o.keep = true;
    else if (a === '-h' || a === '--help') o.help = true;
    else if (!a.startsWith('-') && !o.target) o.target = a;
    else throw new Error('unknown argument: ' + a);
  }
  if (!['md', 'json'].includes(o.format)) throw new Error('--format must be md or json');
  if (!['high', 'medium', 'low', 'never'].includes(o.failOn)) throw new Error('--fail-on must be high, medium, low or never');
  return o;
}

export function remoteUrl(target) {
  const gh = /^gh:([\w.-]+)\/([\w.-]+)$/.exec(target);
  if (gh) return `https://github.com/${gh[1]}/${gh[2].replace(/\.git$/, '')}.git`;
  if (/^https:\/\/[\w.-]+\/[\w./-]+$/.test(target)) return target;
  return null;
}

/** Shallow clone with every code-running path off: no hooks, no submodules, no LFS, no file:// transport. */
function safeClone(url, ref) {
  const dir = mkdtempSync(join(tmpdir(), 'repo-audit-'));
  const args = ['-c', 'core.hooksPath=/dev/null', '-c', 'protocol.file.allow=never', '-c', 'protocol.ext.allow=never',
    '-c', 'core.fsmonitor=false', 'clone', '--depth', '1', '--no-recurse-submodules', '--quiet'];
  if (ref) args.push('--branch', ref);
  args.push('--', url, join(dir, 'repo'));
  const env = { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1', GIT_CONFIG_NOSYSTEM: '1' };
  try {
    execFileSync('git', args, { stdio: ['ignore', 'ignore', 'inherit'], env });
    const commit = execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-C', join(dir, 'repo'), 'rev-parse', 'HEAD'], { encoding: 'utf8', env }).trim();
    return { dir, root: join(dir, 'repo'), commit };
  } catch (e) {
    // The caller never learns `dir` on failure, so remove only what this call created.
    rmSync(dir, { recursive: true, force: true });
    throw e;
  }
}

export function main(argv) {
  let o;
  try { o = parseArgs(argv); } catch (e) { console.error(e.message + '\n' + USAGE); return 3; }
  if (o.help || !o.target) { console.error(USAGE); return o.help ? 0 : 3; }

  let root, meta = { target: o.target }, cleanup = null;
  const url = remoteUrl(o.target);
  if (url) {
    try { const c = safeClone(url, o.ref); root = c.root; meta.commit = c.commit; cleanup = c.dir; }
    catch (e) { console.error('clone failed: ' + e.message); return 3; }
  } else {
    root = resolve(o.target);
    if (!existsSync(root) || !statSync(root).isDirectory()) { console.error('not a directory: ' + o.target + '\n' + USAGE); return 3; }
  }

  try {
    const result = audit(root, meta);
    const text = o.format === 'json' ? jsonSafe(JSON.stringify(result, null, 2)) + '\n' : toMarkdown(result);
    if (o.out) writeFileSync(o.out, text); else process.stdout.write(text);
    console.error(`verdict: ${result.verdict} (high ${result.counts.high}, medium ${result.counts.medium}, low ${result.counts.low})`);
    if (o.failOn === 'never') return 0;
    return result.findings.some(f => rank(f.severity) <= rank(o.failOn)) ? 1 : 0;
  } finally {
    if (cleanup && !o.keep) rmSync(cleanup, { recursive: true, force: true });
    else if (cleanup) console.error('kept clone at ' + root);
  }
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('repo-audit.mjs') || process.argv[1]?.endsWith('repo-audit')) {
  process.exitCode = main(process.argv.slice(2));
}
