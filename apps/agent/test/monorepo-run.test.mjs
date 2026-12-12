import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { buildDockerRunArgs, cleanContainerLogs, cleanDockerBuildFailure } from '../src/docker.mjs';
import { runSandbox } from '../src/run.mjs';

// Shaped like Bilal's real 2026-12-11 log: npm notices in the install step,
// the actual error in the build step, buildkit prefixes everywhere.
const BILAL_LOG = `
#10 [5/7] RUN npm ci --ignore-scripts
#10 11.69 up to date, audited 6 packages in 4s
#10 11.70
#10 11.70 found 0 vulnerabilities
#10 11.71 npm notice
#10 11.71 npm notice New major version of npm available! 10.9.9 -> 12.2.3
#10 11.71 npm notice Changelog: https://github.com/npm/cli/releases/tag/v12.2.3
#10 11.71 npm notice To update run: npm install -g npm@12.2.3
#10 DONE 12.1s
#11 [6/7] COPY . .
#11 DONE 0.2s
#12 [7/7] RUN npm run build
#12 1.433
#12 1.433 > vibe-verdict@0.1.0 build
#12 1.500 > npm -w @vibe-verdict/web run build
#12 2.100 src/index.ts(12,5): error TS2307: Cannot find module 'wrangler'
#12 2.200 npm error Lifecycle script \`build\` failed with error:
#12 2.200 npm error code 2
#12 ERROR: process "/bin/sh -c npm run build" did not complete successfully: exit code: 2
------
 > [7/7] RUN npm run build:
------
ERROR: failed to solve: process "/bin/sh -c npm run build" did not complete successfully: exit code: 2
`;

test('build failure: failing step + real error only, no npm notices or prefixes', () => {
  const msg = cleanDockerBuildFailure(BILAL_LOG);
  assert.match(msg, /^Docker build failed at `npm run build` \(exit code 2\):/);
  assert.match(msg, /error TS2307: Cannot find module 'wrangler'/);
  assert.ok(!/npm notice|audited|New major version|#10|#12|11\.69|failed to solve/.test(msg), msg);
  assert.ok(msg.length < 950, `too long: ${msg.length}`);
});

test('build failure without buildkit structure still reads cleanly', () => {
  const msg = cleanDockerBuildFailure('Step 3/7 : RUN npm ci\nnpm error code ELOCKVERIFY\nnpm error lock file out of sync\n');
  assert.match(msg, /^Docker build failed:/);
  assert.match(msg, /ELOCKVERIFY/);
  assert.equal(cleanDockerBuildFailure(''), 'Docker build failed (no error output captured).');
});

test('container logs: ANSI/noise stripped, last meaningful lines kept', () => {
  const logs = cleanContainerLogs(
    '\x1b[32mready\x1b[0m\n\nnpm notice blah\nError: Cannot find module ./server.js\n    at node:internal/modules/cjs/loader:1\n');
  assert.match(logs, /Cannot find module/);
  assert.ok(!logs.includes('\x1b') && !logs.includes('npm notice'));
});

test('docker run args: plan tmpfs added capped, unsafe paths refused', () => {
  const args = buildDockerRunArgs({ image: 'i', containerName: 'c', hostPort: 4173,
    tmpfs: ['/app/apps/web/.wrangler'] });
  assert.ok(args.includes('/app/apps/web/.wrangler:rw,noexec,nosuid,size=256m,mode=1777'));
  assert.ok(args.includes('--read-only') && args.includes('--cap-drop=ALL'));
  assert.throws(() => buildDockerRunArgs({ image: 'i', containerName: 'c', hostPort: 4173,
    tmpfs: ['/etc'] }), /invalid sandbox tmpfs/);
  assert.throws(() => buildDockerRunArgs({ image: 'i', containerName: 'c', hostPort: 4173,
    tmpfs: ['/app/../etc'] }), /invalid sandbox tmpfs/);
});

function fixture(files) {
  const dir = mkdtempSync(join(tmpdir(), 'vv-agent-mono-'));
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(join(dir, dirname(rel)), { recursive: true });
    writeFileSync(join(dir, rel), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return dir;
}
const MONOREPO = {
  'package.json': { private: true, workspaces: ['apps/*', 'packages/*'],
    scripts: { build: 'npm -w web run build' } },
  'package-lock.json': '{}',
  'apps/web/package.json': { name: 'web', dependencies: { express: '4' }, main: 'server.js' },
  'apps/web/server.js': 'require("express")().listen(3000);',
  'apps/web/.env.example': 'API_KEY=\n',
  'packages/ui/package.json': { name: 'ui', exports: { '.': './index.js' } },
  'packages/ui/index.js': '',
};

test('run with fake Docker: monorepo builds chosen app, logs choice, dummy env only', async () => {
  const repo = fixture(MONOREPO);
  const calls = [];
  const logs = [];
  let dockerfile = '';
  const fakeExec = async (cmd, args) => {
    calls.push([cmd, ...args]);
    if (args[0] === '--version') return { code: 0, stdout: 'Docker version 27', stderr: '', error: null };
    if (args[0] === 'info') return { code: 0, stdout: '27', stderr: '', error: null };
    if (args[0] === 'build') dockerfile = readFileSync(args[args.indexOf('--file') + 1], 'utf8');
    return { code: 0, stdout: '', stderr: '', error: null };
  };
  const result = await runSandbox({ repoPath: repo, checkOnly: true, exec: fakeExec,
    fetchImpl: async () => ({ status: 200 }), log: (l) => logs.push(l) });
  assert.equal(result.stack, 'express');
  assert.equal(result.appDir, 'apps/web');
  assert.match(result.detail, /Monorepo \(npm\/yarn workspaces\): ran apps\/web/);
  assert.match(logs.join('\n'), /Chosen app: apps\/web/);
  assert.match(dockerfile, /RUN --mount=type=cache,target=\/tmp\/\.npm-cache npm ci --ignore-scripts/);
  assert.match(dockerfile, /WORKDIR \/app\/apps\/web/);
  const runCall = calls.find((c) => c[1] === 'run');
  assert.ok(runCall.includes('API_KEY=dummy-not-a-real-secret')); // app .env.example, dummy
  assert.ok(runCall.includes('127.0.0.1:4173:3000'));
});

test('run: build failure surfaces the clean message; blocked monorepo is clear', async () => {
  const failingExec = async (cmd, args) => {
    if (args[0] === '--version') return { code: 0, stdout: 'Docker version 27', stderr: '', error: null };
    if (args[0] === 'info') return { code: 0, stdout: '27', stderr: '', error: null };
    if (args[0] === 'build') return { code: 1, stdout: '', stderr: BILAL_LOG, error: null };
    return { code: 0, stdout: '', stderr: '', error: null };
  };
  await assert.rejects(
    runSandbox({ repoPath: fixture(MONOREPO), checkOnly: true, exec: failingExec, log: () => {} }),
    (err) => {
      assert.match(err.message, /^Docker build failed at `npm run build`/);
      assert.ok(!err.message.includes('npm notice'));
      return true;
    });

  const libsOnly = fixture({
    'package.json': { private: true, workspaces: ['packages/*'] },
    'packages/a/package.json': { name: 'a', exports: { '.': './index.js' } },
    'packages/a/index.js': '',
  });
  await assert.rejects(
    runSandbox({ repoPath: libsOnly, checkOnly: true, exec: failingExec, log: () => {} }),
    (err) => err.isBlocked === true && /no runnable web app/.test(err.message));
});
