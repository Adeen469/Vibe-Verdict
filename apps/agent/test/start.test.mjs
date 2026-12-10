import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { saveConfig } from '../src/config.mjs';
import { executeJob, redact, startAgent, validateJob } from '../src/start.mjs';

const JOB = { id: '12345678-1234-1234-1234-123456789abc', kind: 'repo', target: 'Adeen469/Vibe-Verdict' };
const jsonRes = (body, status = 200) => ({ ok: status < 300, status, json: async () => body });

test('validateJob: only owner/repo, traversal rejected', () => {
  assert.equal(validateJob(JOB).ok, true);
  assert.equal(validateJob({ ...JOB, kind: 'url', target: 'https://x.example' }).ok, false);
  assert.equal(validateJob({ ...JOB, target: '../etc' }).ok, false);
  assert.equal(validateJob({ ...JOB, target: 'a/b/c' }).ok, false);
  assert.match(redact('token=ghp_123456789012345678901234567890'), /\[redacted\]/);
});

test('start polls, claims, posts progress + result, token only in header', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-start-'));
  saveConfig({ server: 'https://example.com', token: 'agent-token-1234567890' }, home);
  const calls = [];
  let claims = 0;
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), auth: init.headers.authorization, body: init.body });
    if (String(url).endsWith('/claim')) {
      claims += 1;
      return jsonRes({ job: claims === 1 ? null : JOB });
    }
    return jsonRes({ ok: true });
  };
  const logs = [];
  const code = await startAgent({
    homeDir: home, fetchImpl, maxPolls: 2, sleep: async () => {},
    log: (m) => logs.push(m), errorLog: (m) => logs.push(m),
    execute: async (job, { onStage }) => {
      await onStage('testing');
      return { ok: true, result: { status: 'done', summary: 'ok', findings: [] } };
    },
  });
  assert.equal(code, 0);
  assert.ok(calls.some((c) => c.url.endsWith('/progress')));
  assert.ok(calls.some((c) => c.url.endsWith('/result')));
  assert.ok(calls.every((c) => c.auth === 'Bearer agent-token-1234567890'));
  assert.ok(!logs.join('\n').includes('agent-token'));
  assert.match(logs.join('\n'), /Waiting for sandbox jobs/);
});

test('start without pairing explains pair step, exit 2', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-start-'));
  const errs = [];
  assert.equal(await startAgent({ homeDir: home, errorLog: (m) => errs.push(m), log: () => {} }), 2);
  assert.match(errs.join('\n'), /not paired/);
});

test('executeJob: private/failed clone is Blocked, never fake pass', async () => {
  const out = await executeJob(JOB, {
    log: () => {},
    exec: async () => ({ code: 128, stdout: '', stderr: 'not found', error: null }),
  });
  assert.equal(out.ok, false);
  assert.equal(out.result.status, 'blocked');
  assert.match(out.result.summary, /private/i);
});

test('executeJob: clone + sandbox onReady findings collected + redacted', async () => {
  const out = await executeJob(JOB, {
    log: () => {},
    exec: async (cmd, args) => {
      assert.equal(cmd, 'git');
      assert.ok(args.includes('https://github.com/Adeen469/Vibe-Verdict.git'));
      assert.ok(!args.join(' ').includes('token'));
      return { code: 0, stdout: '', stderr: '', error: null };
    },
    sandbox: async ({ onReady }) => {
      await onReady({ url: 'http://127.0.0.1:4173/', stack: 'next' });
      return { stack: 'next' };
    },
    runners: async () => [{ category: 'Functional', severity: 'pass',
      title: 'loads', evidence: 'key=sk-123456789012345678901234', fix: '' }],
  });
  assert.equal(out.ok, true);
  assert.equal(out.result.status, 'done');
  assert.ok(!JSON.stringify(out).includes('sk-1234'));
  assert.match(out.result.summary, /Sandbox audit done/);
});
