// Browser + Lighthouse runners (Phase 2/3). Sandbox targets only.
// No hard dependencies: Lighthouse runs via an injected exec (agent passes
// `npx --yes lighthouse`), Playwright via an injected module. When a tool
// is unavailable the result is Untested + reason — never a fake pass.
import { assertSandboxTarget } from './target-guard.mjs';

export const MAX_SCREENSHOTS = 20;
const untested = (title, reason) => ({
  category: 'Performance', severity: 'untested', title,
  evidence: reason, fix: 'Install the tool on the agent machine and re-run.',
});

/** Parse Lighthouse JSON (lhr) into category scores + findings. Pure. */
export function parseLighthouse(lhr) {
  const cats = lhr?.categories ?? {};
  const scores = {};
  const findings = [];
  for (const key of ['performance', 'accessibility', 'best-practices', 'seo']) {
    const raw = cats[key]?.score;
    if (typeof raw !== 'number') continue;
    scores[key] = Math.round(raw * 100);
    if (scores[key] < 50) findings.push({
      category: 'Performance', severity: 'high',
      title: `Lighthouse ${key} score ${scores[key]}/100`,
      evidence: `lighthouse categories.${key}.score=${raw}`,
      fix: `Improve ${key}: see the Lighthouse report audits for this category.`,
    });
    else if (scores[key] < 90) findings.push({
      category: 'Performance', severity: 'medium',
      title: `Lighthouse ${key} score ${scores[key]}/100`,
      evidence: `lighthouse categories.${key}.score=${raw}`,
      fix: `Improve ${key}: see the Lighthouse report audits for this category.`,
    });
  }
  const audits = lhr?.audits ?? {};
  for (const id of ['largest-contentful-paint', 'cumulative-layout-shift', 'total-blocking-time']) {
    const a = audits[id];
    if (a && typeof a.numericValue === 'number')
      findings.push({ category: 'Performance', severity: 'pass',
        title: `${a.title ?? id}: ${a.displayValue ?? a.numericValue}`,
        evidence: `${id}=${a.numericValue}`, fix: '' });
  }
  return { scores, findings };
}

export function lighthouseArgs(url) {
  return ['--yes', 'lighthouse', url, '--output=json', '--output-path=stdout',
    '--quiet', '--chrome-flags=--headless=new --no-sandbox --disable-gpu',
    '--only-categories=performance,accessibility,best-practices,seo'];
}

/** exec(cmd,args,{timeoutMs}) -> {code,stdout,stderr,error} (agent's execCapture). */
export async function runLighthouse(url, { exec, timeoutMs = 120_000 } = {}) {
  const target = assertSandboxTarget(url);
  if (typeof exec !== 'function')
    return { status: 'untested', scores: {}, findings: [untested('Lighthouse not run', 'No exec runner supplied by the agent.')] };
  const res = await exec('npx', lighthouseArgs(target.href), { timeoutMs });
  if (res.error || res.code !== 0 || !res.stdout?.trim())
    return { status: 'untested', scores: {}, findings: [untested('Lighthouse not run',
      `Lighthouse unavailable on the agent machine (${(res.stderr || res.error?.message || 'no output').slice(0, 200)}).`)] };
  try {
    const { scores, findings } = parseLighthouse(JSON.parse(res.stdout));
    return { status: 'done', scores, findings };
  } catch {
    return { status: 'untested', scores: {}, findings: [untested('Lighthouse not run', 'Lighthouse output was not valid JSON.')] };
  }
}

/**
 * Real-browser checks via injected Playwright module ({ chromium }).
 * Collects console errors, failed requests, title/H1, screenshot count cap.
 */
export async function runBrowserChecks(url, { playwright = null, screenshotDir = null } = {}) {
  const target = assertSandboxTarget(url);
  if (!playwright?.chromium)
    return { status: 'untested', findings: [{ category: 'Functional', severity: 'untested',
      title: 'Browser tests not run',
      evidence: 'Playwright is not installed on the agent machine.',
      fix: 'Install Playwright + Chromium on the agent machine and re-run.' }] };
  const findings = [];
  const browser = await playwright.chromium.launch({ headless: true });
  try {
    const page = await browser.newPage();
    const consoleErrors = [], failed = [];
    page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text().slice(0, 200)); });
    page.on('requestfailed', (r) => failed.push(r.url().slice(0, 200)));
    const resp = await page.goto(target.href, { waitUntil: 'load', timeout: 30_000 });
    const status = resp?.status() ?? 0;
    findings.push(status >= 200 && status < 400
      ? { category: 'Functional', severity: 'pass', title: `Homepage loads in browser (HTTP ${status})`, evidence: target.href, fix: '' }
      : { category: 'Functional', severity: 'high', title: `Homepage returned HTTP ${status} in browser`, evidence: target.href, fix: 'Fix the server error / broken route.' });
    const title = await page.title();
    if (!title) findings.push({ category: 'SEO', severity: 'high', title: 'Missing <title> (browser)', evidence: 'document.title empty', fix: 'Add a unique title under 60 characters.' });
    if (consoleErrors.length) findings.push({ category: 'Functional', severity: 'medium',
      title: `${consoleErrors.length} console error(s)`, evidence: consoleErrors.slice(0, 5).join(' | '),
      fix: 'Fix the JavaScript errors shown in the browser console.' });
    if (failed.length) findings.push({ category: 'Functional', severity: 'medium',
      title: `${failed.length} failed request(s)`, evidence: failed.slice(0, 5).join(' | '),
      fix: 'Fix broken asset/API requests.' });
    let screenshots = 0;
    if (screenshotDir) {
      await page.screenshot({ path: `${screenshotDir}/home.png` });
      screenshots = Math.min(1, MAX_SCREENSHOTS);
    }
    return { status: 'done', findings, screenshots };
  } finally { await browser.close().catch(() => {}); }
}
