import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { cloneRepo, formatFindingsTable, renderTerminalReport, reportFileBase, runAudit, validateRepoTarget } from '../src/audit.mjs';
import { saveConfig } from '../src/config.mjs';
import { scoreCategories } from '../src/scoring.mjs';
import { runStaticAudit } from '../src/static-audit.mjs';

function writeRepo(dir, files) {
  for (const [rel, content] of Object.entries(files)) {
    const full = join(dir, rel);
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, content);
  }
}

const CLEAN = {
  '.gitignore': '.env\nnode_modules\n',
  'README.md': '# sample\n',
  LICENSE: 'MIT\n',
  'package.json': JSON.stringify({ scripts: { test: 'node --test' } }),
  'package-lock.json': '{}',
  '.github/workflows/ci.yml': 'name: ci\n',
  'index.js': "console.log('hi');\n",
};

const DIRTY = {
  '.env': 'API_KEY=supersecretvalue\n',
  'index.js': `const key = "${'sk-' + 'aB3xK9mQ7zR2wT5yU8iO1pL4sD6fG0hJ'}";\n`,
  'package.json': JSON.stringify({}),
};

test('validateRepoTarget: owner/repo only, traversal rejected', () => {
  assert.equal(validateRepoTarget('octo/sample').ok, true);
  assert.equal(validateRepoTarget('a/b/c').ok, false);
  assert.equal(validateRepoTarget('../etc').ok, false);
  assert.equal(validateRepoTarget('https://github.com/octo/sample').ok, false);
  assert.match(validateRepoTarget('x').reason, /owner\/repo/);
});

test('static audit: clean fixture passes, no critical', () => {
  const repo = mkdtempSync(join(tmpdir(), 'vv-audit-clean-'));
  writeRepo(repo, CLEAN);
  const { findings } = runStaticAudit(repo, { log: () => {} });
  assert.ok(!findings.some((f) => f.severity === 'critical'));
  assert.ok(findings.some((f) => f.title === '.gitignore covers env files' && f.severity === 'pass'));
  assert.ok(findings.some((f) => f.title === 'Test script present' && f.severity === 'pass'));
  assert.ok(findings.some((f) => f.title === 'No secret patterns found in scanned files'));
  assert.ok(!findings.some((f) => f.title === 'No CI workflow'));
  assert.ok(!findings.some((f) => f.title === 'No LICENSE file'));
});

test('static audit: extensionless README counts (octocat/Hello-World has README)', () => {
  const repo = mkdtempSync(join(tmpdir(), 'vv-audit-readme-'));
  writeRepo(repo, { README: 'Hello World\n', '.gitignore': '.env\n' });
  const { findings } = runStaticAudit(repo, { log: () => {} });
  assert.ok(!findings.some((f) => f.title === 'No README'));
});

test('static audit: dirty fixture is critical (.env + secret), values never echoed', () => {
  const repo = mkdtempSync(join(tmpdir(), 'vv-audit-dirty-'));
  writeRepo(repo, DIRTY);
  const { findings } = runStaticAudit(repo, { log: () => {} });
  assert.ok(findings.some((f) => f.severity === 'critical' && f.title === 'Committed .env file'));
  assert.ok(findings.some((f) => f.severity === 'critical' && f.title === 'Possible secret in index.js'));
  assert.ok(findings.some((f) => f.title === 'No .gitignore'));
  assert.ok(findings.some((f) => f.title === 'No test script'));
  assert.ok(!JSON.stringify(findings).includes('aB3xK9'), 'secret value must not appear');
  assert.ok(!JSON.stringify(findings).includes('supersecretvalue'));
});

test('scoring: same thresholds as the web (85+ Ready, 60-84 Needs Work, <60 / Critical = Do Not Launch)', () => {
  // No findings at all: every category is Untested (no score), never a
  // fake 100/100 Ready.
  assert.ok(scoreCategories([]).categories.every((c) => c.score === null && c.untestedOnly));
  assert.equal(scoreCategories([{ category: 'Security', severity: 'critical', title: 'x', evidence: '', fix: '' }]).verdict, 'Do Not Launch');
  const highs = ['Security', 'Functional', 'Endpoint Security', 'Performance'].map((c) => (
    { category: c, severity: 'high', title: `bad ${c}`, evidence: '', fix: '' }));
  const mid = scoreCategories(highs);
  assert.ok(mid.score >= 60 && mid.score < 85, `expected Needs Work range, got ${mid.score}`);
  assert.equal(mid.verdict, 'Needs Work');
  const manyHighs = [
    ...Array.from({ length: 4 }, (_, i) => ({ category: 'Security', severity: 'high', title: `s${i}`, evidence: '', fix: '' })),
    ...Array.from({ length: 3 }, (_, i) => ({ category: 'Functional', severity: 'high', title: `f${i}`, evidence: '', fix: '' })),
    ...Array.from({ length: 3 }, (_, i) => ({ category: 'Endpoint Security', severity: 'high', title: `e${i}`, evidence: '', fix: '' })),
  ];
  const lowScore = scoreCategories(manyHighs);
  assert.ok(lowScore.score < 60, `expected score < 60, got ${lowScore.score}`);
  assert.equal(lowScore.verdict, 'Do Not Launch');
});

test('terminal report: header, category paragraphs, findings table, fix prompt', () => {
  const findings = [
    { category: 'Security', severity: 'critical', title: 'Committed .env file', evidence: '.env', fix: 'Remove it.' },
    { category: 'Functional', severity: 'pass', title: 'Homepage smoke test (HTTP 200)', evidence: 'GET /', fix: '' },
  ];
  const { categories, score, verdict } = scoreCategories(findings);
  const text = renderTerminalReport({
    target: 'octo/sample', generatedAt: '2026-12-12T00:00:00.000Z',
    score, verdict, categories, findings, limits: ['Sandbox: test.'],
  });
  assert.match(text, /Vibe Verdict - Audit Report/);
  assert.match(text, /Repo: octo\/sample/);
  assert.match(text, /Score: \d+\/100\s+Verdict: Do Not Launch/);
  assert.match(text, /Security - \d+\/100\./);
  assert.match(text, /Severity\s+\| Category\s+\| Issue\s+\| Evidence\s+\| Fix/);
  assert.match(text, /Committed \.env file/);
  assert.match(text, /AI fix prompt/);
  assert.ok(!/[^\x00-\x7f]/.test(text), 'terminal report is ASCII-safe');
  assert.ok(formatFindingsTable(findings).includes('critical'));
});

test('reportFileBase sanitizes owner/repo and uses the date', () => {
  assert.equal(reportFileBase('octo', 'sample', new Date('2026-12-12T00:00:00Z')),
    'vibe-verdict-report-octo-sample-2026-12-12');
  assert.match(reportFileBase('../x', 'y!z', new Date('2026-12-12T00:00:00Z')), /^vibe-verdict-report-[A-Za-z0-9._-]+-2026-12-12$/);
});

function cloneExec(fixture) {
  return async (cmd, args) => {
    assert.equal(cmd, 'git');
    const dir = args[args.length - 1];
    mkdirSync(dir, { recursive: true });
    writeRepo(dir, fixture);
    return { code: 0, stdout: '', stderr: '', error: null };
  };
}

const fakeSandbox = async ({ onReady }) => {
  await onReady({ url: 'http://127.0.0.1:4173/', stack: 'express', appDir: null, detail: 'Single app at root [express].' });
  return { stack: 'express', appDir: null, detail: 'Single app at root [express].' };
};

test('runAudit: mocked clone+sandbox writes JSON+PDF, re-test comparison on second run', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-audit-home-'));
  const outDir = mkdtempSync(join(tmpdir(), 'vv-audit-out-'));
  const logs = [];
  const opts = {
    homeDir: home, outDir, log: (m) => logs.push(m),
    exec: cloneExec(CLEAN),
    sandbox: fakeSandbox,
    runners: async () => [
      { category: 'Functional', severity: 'pass', title: 'Homepage smoke test (HTTP 200)', evidence: 'GET /', fix: '' },
      { category: 'Endpoint Security', severity: 'untested', title: 'Login test not run', evidence: 'Untested: no test account.', fix: '' },
    ],
    fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
  };
  const first = await runAudit('octo/sample', opts);
  assert.ok(!first.blocked, JSON.stringify(first));
  assert.ok(existsSync(first.jsonPath));
  assert.ok(existsSync(first.pdfPath));
  assert.match(first.jsonPath, /vibe-verdict-report-octo-sample-\d{4}-\d{2}-\d{2}\.json$/);
  assert.match(first.pdfPath, /\.pdf$/);
  const stored = JSON.parse(readFileSync(first.jsonPath, 'utf8'));
  assert.equal(stored.target, 'octo/sample');
  assert.equal(typeof stored.score, 'number');
  assert.ok(['Ready', 'Needs Work', 'Do Not Launch'].includes(stored.verdict));
  assert.ok(stored.findings.some((f) => f.title.startsWith('Sandbox app started')));
  const pdfText = readFileSync(first.pdfPath, 'latin1');
  assert.ok(pdfText.startsWith('%PDF-1.4'));
  assert.ok(pdfText.includes('octo/sample'));
  assert.ok(pdfText.includes(`Score: ${stored.score}/100`));
  assert.ok(pdfText.includes('Page 1 of'));

  const logs2 = [];
  const second = await runAudit('octo/sample', { ...opts, log: (m) => logs2.push(m) });
  assert.ok(second.comparison, 'second run compares against the first JSON');
  assert.match(logs2.join('\n'), /Re-test comparison: Score \d+ -> \d+ \(\+0\)/);
});

test('runAudit: creates a missing --out-dir instead of crashing', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-audit-home-'));
  const outDir = join(tmpdir(), `vv-audit-missing-${Date.now()}`);
  const out = await runAudit('octo/sample', {
    homeDir: home, outDir, log: () => {},
    exec: cloneExec(CLEAN),
    sandbox: async () => { throw new Error('docker: not found'); },
    fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
  });
  assert.ok(!out.blocked);
  assert.ok(existsSync(out.jsonPath));
  assert.ok(existsSync(out.pdfPath));
});

test('runAudit: sandbox unavailable still produces a report with Untested findings', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-audit-home-'));
  const outDir = mkdtempSync(join(tmpdir(), 'vv-audit-out-'));
  const out = await runAudit('octo/sample', {
    homeDir: home, outDir, log: () => {},
    exec: cloneExec(CLEAN),
    sandbox: async () => { throw new Error('docker: not found'); },
    fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
  });
  assert.ok(!out.blocked);
  assert.ok(out.report.findings.some((f) => f.severity === 'untested' && f.title === 'Sandbox tests not run'));
  assert.ok(out.report.limits.some((l) => /Sandbox tests not run/.test(l)));
  assert.ok(existsSync(out.pdfPath));
});

test('cloneRepo: private/failed clone without a token is Blocked with the login reason', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-audit-home-'));
  const workDir = mkdtempSync(join(tmpdir(), 'vv-audit-work-'));
  const out = await cloneRepo('octo', 'private-repo', workDir, {
    exec: async () => ({ code: 128, stdout: '', stderr: 'not found', error: null }),
    log: () => {}, homeDir: home,
    fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
  });
  assert.equal(out.ok, false);
  assert.match(out.reason, /run `vibe-agent login`/);
});

test('cloneRepo: private clone retries with the linked GitHub token, in memory only', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-audit-home-'));
  saveConfig({ server: 'https://example.com', token: 'agent-token-1234567890' }, home);
  const workDir = mkdtempSync(join(tmpdir(), 'vv-audit-work-'));
  const seenUrls = [];
  const logs = [];
  let calls = 0;
  const out = await cloneRepo('octo', 'private-repo', workDir, {
    exec: async (cmd, args) => {
      calls += 1;
      seenUrls.push(args[5]);
      if (calls === 1) return { code: 128, stdout: '', stderr: 'not found', error: null };
      const dir = args[args.length - 1];
      mkdirSync(dir, { recursive: true });
      writeRepo(dir, CLEAN);
      return { code: 0, stdout: '', stderr: '', error: null };
    },
    log: (m) => logs.push(m), homeDir: home,
    fetchImpl: async (url, init) => {
      assert.match(String(url), /\/api\/agent\/github-token$/);
      assert.equal(init.headers.authorization, 'Bearer agent-token-1234567890');
      return { ok: true, status: 200, json: async () => ({ token: 'ghp_testtoken1234567890' }) };
    },
  });
  assert.equal(out.ok, true);
  assert.equal(out.private, true);
  assert.equal(calls, 2);
  assert.ok(!seenUrls[0].includes('ghp_'), 'first clone must not carry a token');
  assert.ok(seenUrls[1].includes('ghp_testtoken1234567890'), 'retry uses the token in the URL');
  assert.ok(!logs.join('\n').includes('ghp_testtoken'), 'token must never be logged');
});

test('static audit: fake test/dummy credentials are one low, never critical', () => {
  const repo = mkdtempSync(join(tmpdir(), 'vv-audit-fixtures-'));
  writeRepo(repo, {
    ...CLEAN,
    'test/auth.test.js': 'const env = { APP_SECRET: "test-secret-value-1234567890", password: "correct horse battery" };\n',
    'src/services.js': 'export const env = { POSTGRES_PASSWORD: "vibe-sandbox-only" };\n',
    'test/keys.test.js': 'const k = "sk-12345678901234567890123456789012";\n',
  });
  const { findings } = runStaticAudit(repo, { log: () => {} });
  assert.ok(!findings.some((f) => f.severity === 'critical'), JSON.stringify(findings));
  const low = findings.find((f) => f.title.startsWith('Test/dummy credential'));
  assert.ok(low && low.severity === 'low');
  assert.match(low.evidence, /3 file\(s\)/);
});

test('static audit: real-format secret in a TEST file still flags critical', () => {
  const repo = mkdtempSync(join(tmpdir(), 'vv-audit-real-test-'));
  writeRepo(repo, {
    ...CLEAN,
    // Assembled at runtime: this file must not carry a literal live key.
    'test/leak.test.js': `const k = "${'sk_live_' + 'aB3xK9mQ7zR2wT5yU8iO1pL4'}";\n`,
    'test/token.test.js': `const t = "${'ghp_' + 'aB3xK9mQ7zR2wT5yU8iO1pL4sD6fG0hJ2k'}";\n`,
  });
  const { findings } = runStaticAudit(repo, { log: () => {} });
  assert.ok(findings.some((f) => f.severity === 'critical' && f.title.includes('test/leak.test.js')));
  assert.ok(findings.some((f) => f.severity === 'critical' && f.title.includes('test/token.test.js')));
});

test('scoring: Untested-only categories get no score and do not inflate the overall', () => {
  const { categories, score } = scoreCategories([
    { category: 'Security', severity: 'pass', title: 'ok', evidence: '', fix: '' },
    { category: 'Functional', severity: 'untested', title: 'Sandbox tests not run', evidence: 'Untested: x', fix: '' },
    { category: 'Performance', severity: 'untested', title: 'Load not run', evidence: 'Untested: x', fix: '' },
  ]);
  const functional = categories.find((c) => c.name === 'Functional');
  assert.equal(functional.score, null);
  assert.equal(functional.untestedOnly, true);
  assert.equal(categories.find((c) => c.name === 'Security').score, 100);
  assert.equal(score, 100); // only scored categories count
  const text = renderTerminalReport({
    target: 'octo/sample', generatedAt: '2026-12-12T00:00:00.000Z',
    score, verdict: 'Ready', categories,
    findings: [{ category: 'Functional', severity: 'untested', title: 'Sandbox tests not run', evidence: 'Untested: x', fix: '' }],
    limits: [],
  });
  assert.match(text, /Functional - Untested \(no score\)/);
});
