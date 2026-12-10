import assert from 'node:assert/strict';
import test from 'node:test';
import { parseLighthouse, runBrowserChecks, runLighthouse } from '../src/browser.mjs';

const lhr = { categories: {
    performance: { score: 0.42 }, accessibility: { score: 0.95 },
    'best-practices': { score: 0.8 }, seo: { score: 1 } },
  audits: { 'largest-contentful-paint': { numericValue: 4200, displayValue: '4.2 s', title: 'LCP' } } };

test('parseLighthouse scores + findings', () => {
  const { scores, findings } = parseLighthouse(lhr);
  assert.equal(scores.performance, 42);
  assert.ok(findings.some((f) => f.severity === 'high' && /performance/.test(f.title)));
  assert.ok(findings.some((f) => f.severity === 'pass' && /LCP/.test(f.title)));
});

test('runLighthouse: done with injected exec, untested when unavailable', async () => {
  const ok = await runLighthouse('http://127.0.0.1:4173/', {
    exec: async () => ({ code: 0, stdout: JSON.stringify(lhr), stderr: '', error: null }) });
  assert.equal(ok.status, 'done');
  const bad = await runLighthouse('http://127.0.0.1:4173/', {
    exec: async () => ({ code: 1, stdout: '', stderr: 'chrome missing', error: null }) });
  assert.equal(bad.status, 'untested');
  assert.match(bad.findings[0].evidence, /chrome missing/);
  await assert.rejects(() => runLighthouse('https://example.com/', { exec: async () => ({}) }));
});

test('runBrowserChecks: untested without playwright, findings with fake', async () => {
  const none = await runBrowserChecks('http://127.0.0.1:4173/');
  assert.equal(none.status, 'untested');
  const page = { on() {}, goto: async () => ({ status: () => 200 }), title: async () => 'Hi' };
  const fake = { chromium: { launch: async () => ({ newPage: async () => page, close: async () => {} }) } };
  const done = await runBrowserChecks('http://127.0.0.1:4173/', { playwright: fake });
  assert.equal(done.status, 'done');
  assert.ok(done.findings.some((f) => f.severity === 'pass'));
});
