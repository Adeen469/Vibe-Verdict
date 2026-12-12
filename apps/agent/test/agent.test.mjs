import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { isMainModule } from '../src/cli.mjs';
import { configPath } from '../src/config.mjs';
import { buildDockerRunArgs, containerState, execCapture, waitForHealth } from '../src/docker.mjs';
import { parseEnvExampleNames, sandboxEnv } from '../src/env.mjs';
import { pairAgent, validatePairCode, validateServerUrl } from '../src/pair.mjs';
import { isExcludedPath, runSandbox, stageRepo } from '../src/run.mjs';

test('docker run args carry every sandbox cap and loopback publish', () => {
  const args = buildDockerRunArgs({
    image: 'img:1',
    containerName: 'c1',
    hostPort: 4173,
    internalPort: 3000,
    env: { B: '2', A: '1' },
  });
  for (const expected of [
    '--cpus=2',
    '--memory=4g',
    '--memory-swap=4g',
    '--pids-limit=256',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--read-only',
  ]) {
    assert.ok(args.includes(expected), `missing ${expected}`);
  }
  const publishAt = args.indexOf('--publish');
  assert.equal(args[publishAt + 1], '127.0.0.1:4173:3000');
  const tmpfsAt = args.indexOf('--tmpfs');
  assert.match(args[tmpfsAt + 1], /^\/tmp:/);
  // Env sorted, image last, no privileged/host-network escape hatches.
  assert.deepEqual(args.slice(-5), ['--env', 'A=1', '--env', 'B=2', 'img:1']);
  assert.ok(!args.includes('--privileged'));
  assert.ok(!args.some((a) => a.includes('network=host')));
});

test('pair code and server URL validation', () => {
  assert.equal(validatePairCode('123456'), true);
  assert.equal(validatePairCode('12345'), false);
  assert.equal(validatePairCode('abcdef'), false);
  assert.throws(() => validateServerUrl('http://example.com'), /https/);
  assert.equal(validateServerUrl('http://localhost:8787').hostname, 'localhost');
  assert.equal(validateServerUrl('https://example.com').protocol, 'https:');
});

test('pair claims code, stores token 0600, never returns it', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-agent-home-'));
  const token = 'test-token-value-that-must-not-leak';
  let seenUrl;
  let seenBody;
  const result = await pairAgent({
    code: '123456',
    server: 'https://example.com',
    homeDir: home,
    fetchImpl: async (url, init) => {
      seenUrl = String(url);
      seenBody = JSON.parse(init.body);
      return { ok: true, status: 200, json: async () => ({ token, agentId: 'a1' }) };
    },
  });
  assert.equal(seenUrl, 'https://example.com/api/agent/pair/claim');
  assert.deepEqual(seenBody, { code: '123456' });
  assert.ok(!JSON.stringify(result).includes(token));
  const stored = JSON.parse(readFileSync(configPath(home), 'utf8'));
  assert.equal(stored.token, token);
  assert.equal(statSync(configPath(home)).mode & 0o777, 0o600);
});

test('pair rejects an expired/used code with a clear message', async () => {
  await assert.rejects(
    pairAgent({
      code: '123456',
      server: 'https://example.com',
      homeDir: mkdtempSync(join(tmpdir(), 'vv-agent-home-')),
      fetchImpl: async () => ({ ok: false, status: 410, json: async () => ({ error: 'expired' }) }),
    }),
    /one-time and expire after 10 minutes/,
  );
});

test('env: only .env.example names, dummy values, real env never used', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vv-agent-env-'));
  writeFileSync(join(dir, '.env.example'), '# comment\nAPI_KEY=\nexport DATABASE_URL=postgres://x\nPORT=9999\n');
  process.env.API_KEY = 'actual-credential-xyz';
  try {
    const env = sandboxEnv(dir);
    assert.equal(env.API_KEY, 'dummy-not-a-real-secret');
    assert.equal(env.DATABASE_URL, 'http://127.0.0.1:9/dummy');
    assert.equal(env.PORT, '3000');
    assert.ok(!JSON.stringify(env).includes('actual-credential-xyz'));
  } finally {
    delete process.env.API_KEY;
  }
  assert.deepEqual(parseEnvExampleNames('A=1\n# B=2\nC=\n'), ['A', 'C']);
});

test('staging excludes secrets, .git, node_modules and symlinks', () => {
  const repo = mkdtempSync(join(tmpdir(), 'vv-agent-repo-'));
  const staging = mkdtempSync(join(tmpdir(), 'vv-agent-staging-'));
  writeFileSync(join(repo, 'package.json'), '{}');
  writeFileSync(join(repo, '.env'), 'SECRET=1');
  writeFileSync(join(repo, '.env.example'), 'SECRET=');
  writeFileSync(join(repo, 'key.pem'), 'x');
  symlinkSync('/etc/passwd', join(repo, 'link.txt'));
  stageRepo(repo, staging);
  assert.ok(existsSync(join(staging, 'package.json')));
  assert.ok(existsSync(join(staging, '.env.example')));
  assert.ok(!existsSync(join(staging, '.env')));
  assert.ok(!existsSync(join(staging, 'key.pem')));
  assert.ok(!existsSync(join(staging, 'link.txt')));
  assert.equal(isExcludedPath('.git', true), true);
  assert.equal(isExcludedPath('node_modules', true), true);
});

test('run without Docker: partial-audit message, nonzero exit code', async () => {
  const repo = mkdtempSync(join(tmpdir(), 'vv-agent-nodocker-'));
  writeFileSync(join(repo, 'package.json'), JSON.stringify({ dependencies: { express: '4' } }));
  writeFileSync(join(repo, 'server.js'), '');
  const noDockerExec = async () => ({ code: null, stdout: '', stderr: '', error: new Error('ENOENT') });
  await assert.rejects(
    runSandbox({ repoPath: repo, exec: noDockerExec, log: () => {} }),
    (err) => {
      assert.match(err.message, /Partial audit only/);
      assert.equal(err.exitCode, 2);
      return true;
    },
  );
});

test('run with fake Docker: builds, runs capped, cleans up container+image', async () => {
  const repo = mkdtempSync(join(tmpdir(), 'vv-agent-fake-'));
  writeFileSync(join(repo, 'package.json'), JSON.stringify({ dependencies: { express: '4' } }));
  writeFileSync(join(repo, 'server.js'), '');
  const calls = [];
  const fakeExec = async (cmd, args) => {
    calls.push([cmd, ...args]);
    if (args[0] === '--version') return { code: 0, stdout: 'Docker version 27', stderr: '', error: null };
    if (args[0] === 'info') return { code: 0, stdout: '27', stderr: '', error: null };
    return { code: 0, stdout: '', stderr: '', error: null };
  };
  const result = await runSandbox({
    repoPath: repo,
    hostPort: 4173,
    checkOnly: true,
    exec: fakeExec,
    fetchImpl: async () => ({ status: 200 }),
    log: () => {},
  });
  assert.equal(result.stack, 'express');
  const runCall = calls.find((c) => c[1] === 'run');
  assert.ok(runCall.includes('--cap-drop=ALL'));
  assert.ok(runCall.includes('127.0.0.1:4173:3000'));
  assert.ok(calls.some((c) => c[1] === 'rm' && c.includes('--force')));
  assert.ok(calls.some((c) => c[1] === 'rmi' && c.includes('--force')));
});

test('isMainModule matches Windows and POSIX entry paths', () => {
  // Regression: doctor produced no output on Windows CMD because
  // `file://${process.argv[1]}` never equals import.meta.url there.
  assert.equal(isMainModule(
    'file:///C:/Users/mrade/vibe-agent/apps/agent/src/cli.mjs',
    'C:\\Users\\mrade\\vibe-agent\\apps\\agent\\src\\cli.mjs'), true);
  assert.equal(isMainModule('file:///home/u/cli.mjs', '/home/u/cli.mjs'), true);
  assert.equal(isMainModule('file:///home/u/cli.mjs', '/home/u/other.mjs'), false);
  assert.equal(isMainModule('file:///home/u/cli.mjs', undefined), false);
});

test('waitForHealth fails fast when the container exits (no full timeout wait)', async () => {
  const started = Date.now();
  await assert.rejects(
    waitForHealth('http://127.0.0.1:4173/', {
      timeoutMs: 120_000, intervalMs: 10,
      fetchImpl: async () => { throw new Error('connect ECONNREFUSED'); },
      checkAlive: async () => ({ running: false, exitCode: '1' }),
    }),
    /container exited \(code 1\)/,
  );
  assert.ok(Date.now() - started < 5_000, 'must not wait the health timeout');
  // A flaky inspect is "unknown", never a false exit.
  const unknown = await containerState(async () => ({ code: 1, stdout: '', stderr: 'x', error: null }), 'c1');
  assert.equal(unknown.running, true);
  const exited = await containerState(async () => ({ code: 0, stdout: 'false 1\n', stderr: '', error: null }), 'c1');
  assert.deepEqual(exited, { running: false, exitCode: '1' });
});

test('execCapture timeout resolves as timedOut instead of hanging (907s build regression)', async () => {
  const started = Date.now();
  const result = await execCapture(
    process.execPath,
    ['-e', 'setTimeout(() => {}, 60_000)'],
    { timeoutMs: 100, killGraceMs: 100 },
  );
  assert.equal(result.timedOut, true);
  assert.match(result.error.message, /timed out/);
  assert.ok(Date.now() - started < 5_000, 'timeout must end the wait promptly');
  const ok = await execCapture(process.execPath, ['-e', 'console.log("hi")'], { timeoutMs: 5_000 });
  assert.equal(ok.code, 0);
  assert.equal(ok.timedOut, false);
  assert.match(ok.stdout, /hi/);
});
