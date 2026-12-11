// `vibe-agent start`: poll the paired server for sandbox jobs, run them
// locally (clone -> Docker sandbox -> test runners), post redacted result.
// Pairing alone does nothing visible; this loop is what makes jobs run.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from './config.mjs';
import { execCapture } from './docker.mjs';
import { validateServerUrl } from './pair.mjs';
import { runSandbox } from './run.mjs';
import { createProgress } from './progress.mjs';
import { runBrowserChecks, runLighthouse } from '../../../packages/test-runners/src/browser.mjs';
import { runEndpointSecurity } from '../../../packages/test-runners/src/endpoint-security.mjs';
import { runLoadTest } from '../../../packages/test-runners/src/load-stress.mjs';
import { runDisasterChecks } from '../../../packages/test-runners/src/disaster.mjs';

export const POLL_MS = 5_000;
const MAX_FINDINGS = 100;

export function redact(value) {
  return String(value ?? '')
    .replace(/gh[pousr]_[A-Za-z0-9]{20,}/g, '[redacted]')
    .replace(/github_pat_[A-Za-z0-9_]{20,}/g, '[redacted]')
    .replace(/sk-[A-Za-z0-9]{20,}/g, '[redacted]')
    .replace(/AKIA[0-9A-Z]{16}/g, '[redacted]')
    .replace(/(authorization\s*:\s*(?:bearer|basic)\s+)\S+/gi, '$1[redacted]')
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/@\s]+@/gi, '$1[redacted]@')
    .replace(/((?:api[_-]?key|secret|password|token)\s*[:=]\s*)[^\s"']+/gi, '$1[redacted]')
    .slice(0, 1000);
}

const cleanFinding = (f) => ({
  category: redact(f?.category || 'Sandbox').slice(0, 60),
  severity: ['critical', 'high', 'medium', 'low', 'pass', 'untested'].includes(f?.severity)
    ? f.severity : 'untested',
  title: redact(f?.title || 'Check').slice(0, 200),
  evidence: redact(f?.evidence || ''),
  fix: redact(f?.fix || '').slice(0, 500),
});

/** Only public GitHub owner/repo jobs run; anything else is Blocked. */
export function validateJob(job) {
  if (!job || typeof job !== 'object') return { ok: false, reason: 'Invalid job payload.' };
  if (typeof job.id !== 'string' || !/^[0-9a-f-]{36}$/i.test(job.id))
    return { ok: false, reason: 'Invalid job id.' };
  if (job.kind !== 'repo')
    return { ok: false, reason: 'Blocked: sandbox jobs need a GitHub repo (owner/repo).' };
  const m = String(job.target ?? '').trim().match(/^([\w.-]+)\/([\w.-]+)$/);
  if (!m || m[1].startsWith('-') || m[1].includes('..') || m[2].startsWith('.') || m[2].includes('..'))
    return { ok: false, reason: 'Blocked: target must be a GitHub repo as owner/repo.' };
  return { ok: true, owner: m[1], repo: m[2] };
}

const blocked = (reason) => ({
  ok: false,
  result: { status: 'blocked', summary: redact(reason),
    findings: [cleanFinding({ category: 'Functional', severity: 'untested',
      title: 'Sandbox audit blocked', evidence: reason,
      fix: 'Fix the reason above and re-run. Private repos are not cloned by the agent yet — no token is sent to your machine.' })] },
});

/**
 * Default sandbox test runners (endpoint security, browser, Lighthouse,
 * homepage smoke, login untested, load 10 VU + stress 50 VU sandbox-only,
 * disaster untested). Shared by `start` (job mode) and `audit` (CLI mode)
 * — the Docker/runner logic lives here exactly once.
 */
export async function defaultSandboxRunners(url, { exec = execCapture } = {}) {
  const findings = [];
  const endpoint = await runEndpointSecurity({ baseUrl: url }).catch((e) => ({
    findings: [{ category: 'Endpoint Security', severity: 'untested',
      title: 'Endpoint security not run', evidence: `Untested: ${e.message}`, fix: '' }] }));
  findings.push(...endpoint.findings);
  let playwright = null;
  try { playwright = await import('playwright'); } catch { /* untested below */ }
  const browser = await runBrowserChecks(url, { playwright }).catch((e) => ({
    findings: [{ category: 'Functional', severity: 'untested',
      title: 'Browser tests not run', evidence: `Untested: ${e.message}`, fix: '' }] }));
  findings.push(...browser.findings);
  const lh = await runLighthouse(url, { exec }).catch((e) => ({
    findings: [{ category: 'Performance', severity: 'untested',
      title: 'Lighthouse not run', evidence: `Untested: ${e.message}`, fix: '' }] }));
  findings.push(...lh.findings);
  // Functional smoke (works without Playwright): homepage answers.
  try {
    const home = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(10_000) });
    findings.push({ category: 'Functional',
      severity: home.status >= 200 && home.status < 400 ? 'pass' : 'high',
      title: `Homepage smoke test (HTTP ${home.status})`,
      evidence: 'GET / on the sandbox app.', fix: home.status < 400 ? '' : 'Fix the server error / broken route.' });
  } catch (e) {
    findings.push({ category: 'Functional', severity: 'untested',
      title: 'Homepage smoke test not run', evidence: `Untested: ${e.message}`, fix: '' });
  }
  findings.push({ category: 'Functional', severity: 'untested',
    title: 'Login test not run',
    evidence: 'Untested: no test account was provided for this sandbox run, so Google/email login flow was not exercised.',
    fix: 'Provide a dedicated test account to enable login testing.' });
  if (lh.scores) for (const [key, score] of Object.entries(lh.scores))
    findings.push({ category: key === 'performance' ? 'Performance'
      : key === 'accessibility' ? 'Accessibility' : key === 'seo' ? 'SEO' : 'Best Practices',
      severity: score >= 90 ? 'pass' : score >= 50 ? 'medium' : 'high',
      title: `Lighthouse ${key} ${score}/100`, evidence: `Lighthouse category score ${score}.`,
      fix: score >= 90 ? '' : `Improve ${key} (see Lighthouse audits).` });
  for (const [mode, vu] of [['load', 10], ['stress', 50]]) {
    const r = await runLoadTest({ baseUrl: url, mode, virtualUsers: vu, durationMs: 10_000 })
      .catch((e) => ({ findings: [{ category: 'Performance', severity: 'untested',
        title: `${mode} test not run`, evidence: `Untested: ${e.message}`, fix: '' }] }));
    findings.push(...(r.findings ?? []));
  }
  const disaster = await runDisasterChecks({}).catch(() => ({ findings: [] }));
  findings.push(...disaster.findings);
  return findings;
}

/**
 * Run the Docker sandbox + runners against an already-cloned repo dir.
 * Shared by executeJob (server jobs) and the CLI `audit` command.
 * @returns {{findings: object[], stack: string, appDir: string|null, detail: string}}
 * @throws on Docker/build/health failure (caller turns it into Blocked/Untested).
 */
export async function runSandboxAudit(cloneDir, {
  exec = execCapture, log = console.log, onStage = async () => {},
  sandbox = runSandbox, runners = null, progress = null,
} = {}) {
  let report = null;
  const run = runners ?? ((url) => defaultSandboxRunners(url, { exec }));
  const sandboxResult = await sandbox({
    repoPath: cloneDir, checkOnly: true, log, progress,
    onReady: async ({ url, stack, appDir, detail }) => {
      await onStage('testing');
      const findings = (await run(url)).slice(0, MAX_FINDINGS).map(cleanFinding);
      findings.unshift(cleanFinding({ category: 'Functional', severity: 'pass',
        title: `Sandbox app started (${stack}${appDir ? ` in ${appDir}` : ''})`,
        evidence: `Docker sandbox built and answered HTTP on 127.0.0.1. ${detail ?? ''}`.trim(),
        fix: '' }));
      report = findings;
    },
  });
  return {
    findings: report ?? [],
    stack: sandboxResult.stack,
    appDir: sandboxResult.appDir ?? null,
    detail: sandboxResult.detail ?? '',
  };
}

/** Clone (public HTTPS only, no credentials) + sandbox + runners. */
export async function executeJob(job, {
  exec = execCapture, log = console.log, onStage = async () => {},
  sandbox = runSandbox, runners = null, progress = null,
} = {}) {
  const v = validateJob(job);
  if (!v.ok) return blocked(v.reason);
  const workDir = mkdtempSync(join(tmpdir(), 'vibe-verdict-job-'));
  const cloneDir = join(workDir, 'repo');
  try {
    await onStage('cloning');
    log(`Job ${job.id.slice(0, 8)}: cloning github.com/${v.owner}/${v.repo} (public, depth 1)...`);
    progress?.start('Cloning repo...');
    let clone;
    try {
      clone = await exec('git',
        ['clone', '--depth', '1', '--single-branch', '--no-tags',
         `https://github.com/${v.owner}/${v.repo}.git`, cloneDir],
        { timeoutMs: 600_000, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
    } finally {
      progress?.stop();
    }
    if (clone.error || clone.code !== 0) {
      const why = clone.error?.code === 'ENOENT'
        ? 'git is not installed on this machine — install Git and re-run.'
        : 'Clone failed: repo is private, not found, or network blocked. Private-repo sandbox clone is Blocked (no GitHub token is sent to the agent).';
      return blocked(why);
    }
    await onStage('sandbox');
    log('Building Docker sandbox and running tests (this can take a few minutes)...');
    const { findings, stack, appDir } = await runSandboxAudit(cloneDir, {
      exec, log, onStage, sandbox, runners, progress,
    });
    const counts = {};
    for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
    return { ok: true, result: { status: 'done', stack,
      summary: `Sandbox audit done (${stack}${appDir ? ` in ${appDir}` : ''}): ` +
        Object.entries(counts).map(([k, n]) => `${n} ${k}`).join(', ') + '.',
      findings } };
  } catch (err) {
    // Run errors are already clean and self-describing (failing build step
    // + real error, or a clear Blocked reason); do not bury them under a
    // prefix or cut them at 500 chars like the first real run did.
    return blocked(redact(err.message).slice(0, 980));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

async function api(fetchImpl, server, token, path, body) {
  const res = await fetchImpl(new URL(path, server), {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify(body ?? {}),
    signal: AbortSignal.timeout(30_000),
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty */ }
  return { res, data };
}

/**
 * Poll-claim-execute loop. Stops cleanly on SIGINT/SIGTERM (after the
 * current job, if any). maxPolls/sleep/fetch/execute are test seams.
 */
export async function startAgent({
  homeDir, fetchImpl = fetch, log = console.log, errorLog = console.error,
  execute = executeJob, sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
  pollMs = POLL_MS, maxPolls = Infinity, signal = null,
} = {}) {
  const config = loadConfig(homeDir);
  if (!config?.token || !config?.server) {
    errorLog('Agent is not paired. Get a pairing code on the website, then run:');
    errorLog('  vibe-agent.cmd pair <code> --server https://vibe-verdict.qaengineer.workers.dev');
    return 2;
  }
  const server = validateServerUrl(config.server).origin;
  let stopped = false;
  const onSignal = () => { stopped = true; log('\nStopping after current job (Ctrl-C)...'); };
  if (!signal) { process.once('SIGINT', onSignal); process.once('SIGTERM', onSignal); }
  else signal.addEventListener?.('abort', onSignal, { once: true });
  log(`Agent paired with ${server}. Waiting for sandbox jobs...`);
  log('Leave this window open. On the website, enter a repo and press "Start complete sandbox audit". Ctrl-C to stop.');
  let backoff = pollMs, polls = 0, lastHeartbeat = Date.now();
  try {
    while (!stopped && polls < maxPolls) {
      polls += 1;
      let claim;
      try {
        claim = await api(fetchImpl, server, config.token, '/api/agent/jobs/claim');
      } catch (err) {
        errorLog(`Could not reach server (${redact(err.cause?.message ?? err.message)}). Retrying...`);
        await sleep(backoff); backoff = Math.min(backoff * 2, 60_000); continue;
      }
      if (claim.res.status === 401) {
        errorLog('Agent token rejected (401). Pair again with a fresh code from the website.');
        return 1;
      }
      if (!claim.res.ok) {
        errorLog(`Claim failed (HTTP ${claim.res.status}). Retrying...`);
        await sleep(backoff); backoff = Math.min(backoff * 2, 60_000); continue;
      }
      backoff = pollMs;
      const job = claim.data?.job ?? null;
      if (!job) {
        if (Date.now() - lastHeartbeat >= 30_000) {
          log(`[${new Date().toLocaleTimeString()}] Still waiting for a job...`);
          lastHeartbeat = Date.now();
        }
        if (polls < maxPolls && !stopped) await sleep(pollMs);
        continue;
      }
      log(`Claimed job for ${redact(job.target)} — running sandbox audit...`);
      const outcome = await execute(job, {
        log,
        progress: createProgress(),
        onStage: async (stage) => {
          await api(fetchImpl, server, config.token,
            `/api/agent/jobs/${job.id}/progress`, { stage }).catch(() => {});
        },
      }).catch((err) => blocked(`Agent error: ${redact(err.message)}`));
      const posted = await api(fetchImpl, server, config.token,
        `/api/agent/jobs/${job.id}/result`, outcome).catch(() => null);
      log(posted?.res?.ok
        ? `Result posted: ${redact(outcome.result?.summary ?? 'done')}`
        : 'Could not post result to server (job may expire).');
      lastHeartbeat = Date.now();
    }
  } finally {
    if (!signal) { process.removeListener('SIGINT', onSignal); process.removeListener('SIGTERM', onSignal); }
  }
  log('Agent stopped.');
  return 0;
}
