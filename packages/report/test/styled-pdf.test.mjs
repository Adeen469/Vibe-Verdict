import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateStyledPdf } from '../src/index.mjs';

function assertValidPdf(bytes) {
  assert.ok(bytes instanceof Uint8Array);
  const text = Buffer.from(bytes).toString('latin1');
  assert.ok(text.startsWith('%PDF-1.4'), 'header');
  assert.ok(text.trimEnd().endsWith('%%EOF'), 'eof');
  const startxref = Number(text.match(/startxref\n(\d+)/)[1]);
  assert.equal(text.slice(startxref, startxref + 4), 'xref');
  const xref = text.slice(startxref);
  const lines = xref.split('\n');
  const count = Number(lines[1].split(' ')[1]);
  for (let id = 1; id < count; id++) {
    const offset = Number(lines[2 + id].slice(0, 10));
    assert.equal(text.slice(offset, offset + `${id} 0 obj`.length), `${id} 0 obj`, `object ${id}`);
  }
  assert.ok(!/[^\x00-\x7f]/.test(text), 'pure ASCII so offsets stay exact');
  return text;
}

const baseReport = (overrides = {}) => ({
  target: 'octo/sample',
  score: 72,
  verdict: 'Needs Work',
  generatedAt: '2026-12-12T00:00:00.000Z',
  stack: 'express',
  categories: [
    { name: 'Security', score: 40, weight: 25 },
    { name: 'Functional', score: 90, weight: 20 },
  ],
  findings: [
    { category: 'Security', severity: 'critical', title: 'Committed .env file', evidence: '.env (value redacted)', fix: 'Remove it and rotate secrets.' },
    { category: 'Functional', severity: 'pass', title: 'Homepage smoke test (HTTP 200)', evidence: 'GET / on the sandbox app.', fix: '' },
  ],
  limits: ['Sandbox: single app at root [express].'],
  ...overrides,
});

test('styled pdf: valid, contains repo/score/verdict, footer page numbers', () => {
  const text = assertValidPdf(generateStyledPdf(baseReport()));
  assert.ok(text.includes('octo/sample'), 'repo name in content stream');
  assert.ok(text.includes('Score: 72/100'), 'score in content stream');
  assert.ok(text.includes('Needs Work'), 'verdict in content stream');
  assert.ok(text.includes('Vibe Verdict'), 'brand header');
  assert.ok(text.includes('Findings'), 'findings section');
  assert.ok(text.includes('Committed .env file'), 'finding title');
  const pageCount = Number(text.match(/\/Count (\d+)/)[1]);
  assert.ok(text.includes(`Page 1 of ${pageCount}`), 'footer page number');
  assert.ok(text.includes(`Page ${pageCount} of ${pageCount}`), 'footer on last page');
  // Verdict badge for "Needs Work" is the warn colour #d9a400.
  assert.ok(text.includes('0.851 0.643 0.000 rg'), 'warn badge fill');
  // Table header row is the dark brand colour #0a071f.
  assert.ok(text.includes('0.039 0.027 0.122 rg'), 'dark header fill');
});

test('styled pdf: Ready verdict uses the pass badge colour', () => {
  const text = assertValidPdf(generateStyledPdf(baseReport({ score: 95, verdict: 'Ready' })));
  assert.ok(text.includes('Ready'), 'verdict text');
  assert.ok(text.includes('0.055 0.561 0.282 rg'), 'pass badge fill #0e8f48');
  const pageCount = Number(text.match(/\/Count (\d+)/)[1]);
  assert.ok(text.includes(`Page 1 of ${pageCount}`));
});

test('styled pdf: many findings paginate, every page has a footer', () => {
  const findings = Array.from({ length: 60 }, (_, i) => ({
    category: i % 2 ? 'Security' : 'Functional',
    severity: ['critical', 'high', 'medium', 'low', 'pass', 'untested'][i % 6],
    title: `Finding number ${i} with a long title that wraps in the table`,
    evidence: `Evidence for finding ${i} with enough detail to wrap.`,
    fix: 'Fix it as recommended.',
  }));
  const text = assertValidPdf(generateStyledPdf(baseReport({ findings })));
  const pageCount = Number(text.match(/\/Count (\d+)/)[1]);
  assert.ok(pageCount >= 3, `expected multi-page, got ${pageCount}`);
  for (let p = 1; p <= pageCount; p++) {
    assert.ok(text.includes(`Page ${p} of ${pageCount}`), `footer Page ${p} of ${pageCount}`);
  }
  assert.ok(text.includes('Findings \\(continued\\)'), 'table repeats its header on later pages');
});

test('styled pdf: empty report still valid with footer', () => {
  const text = assertValidPdf(generateStyledPdf({ target: 'a/b', score: 100, verdict: 'Ready' }));
  assert.ok(text.includes('a/b'));
  const pageCount = Number(text.match(/\/Count (\d+)/)[1]);
  assert.ok(text.includes(`Page 1 of ${pageCount}`));
});
