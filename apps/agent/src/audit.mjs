// `vibe-agent audit <owner/repo>` — the CLI half of the Vibe Verdict pivot.
//
// All testing happens locally in this CLI: clone (depth 1) -> static audit
// -> Docker sandbox (monorepo + Cloudflare Worker support, same capped
// sandbox as `start`) -> endpoint security, browser/Lighthouse if available,
// load 10 VU + stress 50 VU sandbox-only, disaster + login Untested+reason.
// Existing testing types are kept exactly as they are; nothing is invented
// or removed. The report is printed in the terminal (paragraphs + tables)
// and saved as JSON + a styled PDF next to it in the current directory.
//
// Security: public clone over HTTPS with no credentials. A private repo is
// retried only when the user is logged in AND the server returns a linked
// GitHub token (GET /api/agent/github-token, Bearer agent token); the token
// lives only in memory (never logged, printed, or written to disk) and is
// cleared after the clone. Without a token/linked GitHub the repo reports
// Blocked + reason honestly.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { loadConfig } from './config.mjs';
import { execCapture } from './docker.mjs';
import { validateServerUrl } from './pair.mjs';
import { runSandboxAudit, redact } from './start.mjs';
import { createProgress } from './progress.mjs';
import { runStaticAudit } from './static-audit.mjs';
import { scoreCategories } from './scoring.mjs';
import { generateFixPrompts } from '../../../packages/report/src/fix-prompt.mjs';
import { compareReports } from '../../../packages/report/src/compare.mjs';
import { generateStyledPdf } from '../../../packages/report/src/pdf.mjs';

export const DEFAULT_SERVER = 'https://vibe-verdict.qaengineer.workers.dev';

/** Same owner/repo rules as start.mjs validateJob. */
export function validateRepoTarget(raw) {
  const m = String(raw ?? '').trim().match(/^([\w.-]+)\/([\w.-]+)$/);
  if (!m || m[1].startsWith('-') || m[1].includes('..') || m[2].startsWith('.') || m[2].includes('..')) {
    return { ok: false, reason: 'Target must be a GitHub repo as owner/repo.' };
  }
  return { ok: true, owner: m[1], repo: m[2] };
}

export function sanitizeFilePart(s) {
  return String(s).replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80) || 'repo';
}

export function reportFileBase(owner, repo, date = new Date()) {
  const d = date.toISOString().slice(0, 10);
  return `vibe-verdict-report-${sanitizeFilePart(owner)}-${sanitizeFilePart(repo)}-${d}`;
}

async function cloneOnce(exec, owner, repo, dir, githubToken) {
  // Token is embedded in the URL only in memory, only for this one call.
  const url = githubToken
    ? `https://x-access-token:${githubToken}@github.com/${owner}/${repo}.git`
    : `https://github.com/${owner}/${repo}.git`;
  try {
    return await exec('git',
      ['clone', '--depth', '1', '--single-branch', '--no-tags', url, dir],
      { timeoutMs: 600_000, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
  } finally {
    // Clear the only in-memory copy as soon as the call returns.
    githubToken = null; // eslint-disable-line no-param-reassign
  }
}

/**
 * Fetch the user's linked GitHub token from the server (Bearer agent token).
 * Returns the token string, or null when GitHub is not linked / not logged in.
 * The token is never logged; callers must clear it after use.
 */
export async function fetchGithubToken({ homeDir, server = DEFAULT_SERVER, fetchImpl = fetch } = {}) {
  const config = loadConfig(homeDir);
  if (!config?.token) return null;
  let base;
  try { base = validateServerUrl(config.server ?? server); } catch { return null; }
  let res;
  try {
    res = await fetchImpl(new URL('/api/agent/github-token', base), {
      headers: { authorization: `Bearer ${config.token}` },
      signal: AbortSignal.timeout(15_000),
    });
  } catch { return null; }
  if (res.status === 404) return null; // GitHub not linked
  if (!res.ok) return null;
  let body = null;
  try { body = await res.json(); } catch { return null; }
  return typeof body?.token === 'string' && body.token.length > 0 ? body.token : null;
}

/** Clone a repo; private repos retry once with the linked GitHub token. */
export async function cloneRepo(owner, repo, workDir, {
  exec = execCapture, log = console.log, homeDir, server, fetchImpl = fetch,
} = {}) {
  const cloneDir = join(workDir, 'repo');
  const first = await cloneOnce(exec, owner, repo, cloneDir, null);
  if (!first.error && first.code === 0) return { ok: true, cloneDir, private: false };
  const gitMissing = first.error?.code === 'ENOENT';
  if (gitMissing) {
    return { ok: false, reason: 'git is not installed on this machine — install Git and re-run.' };
  }
  // Clone failed: repo may be private or not found. Retry with a linked
  // GitHub token only when the user is logged in.
  let githubToken = null;
  try { githubToken = await fetchGithubToken({ homeDir, server, fetchImpl }); } catch { githubToken = null; }
  if (githubToken) {
    log('Public clone failed — retrying with your linked GitHub account (token kept in memory only).');
    const second = await cloneOnce(exec, owner, repo, cloneDir, githubToken);
    githubToken = null;
    if (!second.error && second.code === 0) return { ok: true, cloneDir, private: true };
    return { ok: false, reason: 'Clone failed even with your linked GitHub account: repo not found, or your GitHub account cannot access it.' };
  }
  return { ok: false,
    reason: 'Blocked: repo is private or not found — run `vibe-agent login` and connect GitHub on the website, then retry. (No token is stored on this machine yet.)' };
}

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, untested: 4, pass: 5 };

/** Terminal output stays plain ASCII: em/en dashes become '-', anything
 * else non-ASCII becomes '?'. (PDF handles non-ASCII via transliteration.) */
function asciiSafe(s) {
  return String(s ?? '').replace(/[—–]/g, '-').replace(/[^\x00-\x7f]/g, '?');
}

function categorySummary(category, findings) {
  const counts = {};
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  const parts = ['critical', 'high', 'medium', 'low', 'pass', 'untested']
    .filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`);
  if (!parts.length) return `${category}: no findings recorded.`;
  const worst = findings.map((f) => f.severity).sort((a, b) => SEVERITY_ORDER[a] - SEVERITY_ORDER[b])[0];
  const top = findings
    .filter((f) => f.severity === worst && f.severity !== 'pass')
    .slice(0, 2).map((f) => f.title).join('; ');
  return `${category}: ${parts.join(', ')}.${top ? ` Worst: ${top}.` : ' All checks passed.'}`;
}

/** Word-wrap text to a width; long words are hard-split. */
export function wrapCell(text, width) {
  const s = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (!s) return [''];
  const words = s.split(' ');
  const out = [];
  let cur = '';
  for (const w of words) {
    let word = w;
    while (word.length > width) {
      if (cur) { out.push(cur); cur = ''; }
      out.push(word.slice(0, width));
      word = word.slice(width);
    }
    if (!cur) cur = word;
    else if (cur.length + 1 + word.length <= width) cur += ` ${word}`;
    else { out.push(cur); cur = word; }
  }
  if (cur) out.push(cur);
  return out;
}

const TABLE_COLS = [
  { key: 'severity', title: 'Severity', width: 10 },
  { key: 'category', title: 'Category', width: 16 },
  { key: 'title', title: 'Issue', width: 30 },
  { key: 'evidence', title: 'Evidence', width: 30 },
  { key: 'fix', title: 'Fix', width: 28 },
];

export function formatFindingsTable(findings) {
  const header = TABLE_COLS.map((c) => c.title.padEnd(c.width)).join(' | ');
  const divider = TABLE_COLS.map((c) => '-'.repeat(c.width)).join('-+-');
  const lines = [header, divider];
  const sorted = [...findings].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
  for (const f of sorted) {
    const cells = TABLE_COLS.map((c) => wrapCell(f[c.key] ?? '', c.width));
    const rows = Math.max(...cells.map((c) => c.length));
    for (let i = 0; i < rows; i++) {
      lines.push(TABLE_COLS.map((c, j) => (cells[j][i] ?? '').padEnd(c.width)).join(' | '));
    }
    lines.push(divider);
  }
  return lines.join('\n');
}

/** Terminal report: header, one paragraph per category, findings table, AI fix prompt. */
export function renderTerminalReport(report) {
  const lines = [];
  lines.push('Vibe Verdict — Audit Report');
  lines.push(`Repo: ${report.target}`);
  lines.push(`Date: ${report.generatedAt}`);
  lines.push(`Score: ${report.score}/100  Verdict: ${report.verdict}`);
  if (report.stack) lines.push(`Stack: ${report.stack}${report.appDir ? ` in ${report.appDir}` : ''}`);
  lines.push('');
  lines.push('Category summaries:');
  for (const c of report.categories ?? []) {
    const catFindings = (report.findings ?? []).filter((f) => f.category === c.name);
    lines.push(`  ${c.name} — ${c.score === null || c.score === undefined ? 'Untested (no score)' : `${c.score}/100`}. ${categorySummary(c.name, catFindings)}`);
  }
  lines.push('');
  const findings = report.findings ?? [];
  if (findings.length) {
    lines.push(`Findings (${findings.length}):`);
    lines.push(formatFindingsTable(findings));
    lines.push('');
  }
  if (report.limits?.length) {
    lines.push('Limits / untested scope:');
    for (const l of report.limits) lines.push(`  - ${l}`);
    lines.push('');
  }
  if (report.comparison?.summary) {
    lines.push(`Re-test comparison: ${report.comparison.summary}`);
    lines.push('');
  }
  const fixPrompts = generateFixPrompts(findings, { target: report.target, stack: report.stack })
    .replace(' 🎉', ''); // terminal output stays plain ASCII-safe
  lines.push('AI fix prompt (paste one section at a time into your AI coding tool):');
  lines.push(fixPrompts);
  return asciiSafe(lines.join('\n'));
}

/**
 * Full CLI audit. Returns {report, jsonPath, pdfPath, comparison} on
 * success, or {blocked:true, reason} when the repo cannot be audited
 * (private/not found, git missing). The PDF + JSON are written next to
 * each other in `outDir` (default: current directory).
 */
export async function runAudit(rawTarget, {
  server = DEFAULT_SERVER, homeDir, outDir = process.cwd(),
  exec = execCapture, fetchImpl = fetch, log = console.log,
  sandbox = null, runners = null, onStage = async () => {}, progress = null,
} = {}) {
  const v = validateRepoTarget(rawTarget);
  if (!v.ok) return { blocked: true, reason: v.reason };
  const { owner, repo } = v;
  const target = `${owner}/${repo}`;
  const workDir = mkdtempSync(join(tmpdir(), 'vibe-verdict-audit-'));
  const spinner = progress ?? createProgress();
  try {
    log(`Auditing ${target}...`);
    log(`[1/3] Cloning github.com/${target} (public, depth 1)...`);
    spinner?.start('Cloning repo...');
    let clone;
    try {
      clone = await cloneRepo(owner, repo, workDir, { exec, log, homeDir, server, fetchImpl });
    } finally {
      spinner?.stop();
    }
    if (!clone.ok) return { blocked: true, reason: clone.reason };
    const cloneDir = clone.cloneDir;

    log('[2/3] Running static audit (secrets, .env, .gitignore, CI, license, tests)...');
    const staticResult = runStaticAudit(cloneDir, { log });
    const findings = [...staticResult.findings];
    const limits = [...staticResult.limits];
    if (clone.private) limits.push('Private repo cloned with your linked GitHub account (token kept in memory only, never stored).');

    log('[3/3] Running Docker sandbox tests (build, endpoint security, browser/Lighthouse, load/stress, disaster)...');
    let stack = null;
    let appDir = null;
    let detail = '';
    try {
      const sandboxResult = await runSandboxAudit(cloneDir, {
        exec, log, onStage, sandbox: sandbox ?? undefined, runners, progress: spinner,
      });
      findings.push(...sandboxResult.findings);
      stack = sandboxResult.stack;
      appDir = sandboxResult.appDir;
      detail = sandboxResult.detail;
      limits.push(`Sandbox: ${detail}`);
    } catch (err) {
      const reason = redact(err.message);
      limits.push(`Sandbox tests not run: ${reason}`);
      const noDocker = err.name === 'NoDockerError';
      findings.push(
        { category: 'Functional', severity: 'untested', title: 'Sandbox tests not run',
          evidence: `Untested: ${reason}`,
          fix: noDocker
            ? 'Install/start Docker and re-run for the complete audit.'
            : 'Fix the reason above and re-run (unsupported stack or sandbox failure, not a Docker install problem).' },
        { category: 'Performance', severity: 'untested', title: 'Load/stress tests not run',
          evidence: 'Untested: sandbox did not start, so no load or stress test ran.', fix: '' },
        { category: 'Disaster Recovery', severity: 'untested', title: 'Disaster checks not run',
          evidence: 'Untested: sandbox did not start, so no disaster check ran.', fix: '' },
      );
      log(`Sandbox unavailable: ${reason}`);
    }
    // Disaster + login are always Untested+reason when no hooks/account exist
    // (defaultSandboxRunners already adds them when the sandbox runs; the
    // no-sandbox path above covers the same ground for that case).
    const { categories, score, verdict } = scoreCategories(findings);
    const report = {
      kind: 'repo', target, phase: 1,
      scopeNote: 'CLI audit: static audit on a local clone + Docker sandbox tests on this machine. All testing happened locally; nothing was uploaded.',
      score, verdict, categories, findings, limits,
      stack, appDir, detail,
      generatedAt: new Date().toISOString(),
    };

    const base = reportFileBase(owner, repo);
    mkdirSync(outDir, { recursive: true });
    const jsonPath = resolve(outDir, `${base}.json`);
    const pdfPath = resolve(outDir, `${base}.pdf`);
    let comparison = null;
    if (existsSync(jsonPath)) {
      try {
        const previous = JSON.parse(readFileSync(jsonPath, 'utf8'));
        comparison = compareReports(previous, report);
        report.comparison = { summary: comparison.summary };
        log(`Re-test comparison: ${comparison.summary}`);
      } catch { /* previous report unreadable — overwrite it */ }
    }
    writeFileSync(jsonPath, `${JSON.stringify(report, null, 2)}\n`);
    writeFileSync(pdfPath, generateStyledPdf(report));
    log(`Report saved: ${jsonPath}`);
    log(`PDF saved: ${pdfPath}`);
    return { report, jsonPath, pdfPath, comparison };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}
