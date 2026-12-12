import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { Progress, SPINNER_FRAMES } from '../src/progress.mjs';
import { runSandbox } from '../src/run.mjs';

function fakeTimer() {
  let cb = null;
  return {
    set: (fn) => { cb = fn; return 1; },
    clear: () => { cb = null; },
    fire: () => { cb?.(); },
  };
}

test('progress (TTY): spinner frames + elapsed time, stop clears the line and prints the final line', () => {
  const out = [];
  const timer = fakeTimer();
  let now = 1000;
  const p = new Progress({
    write: (s) => out.push(s), enabled: true, intervalMs: 250,
    now: () => now, setIntervalFn: timer.set, clearIntervalFn: timer.clear,
  });
  p.start('Building sandbox image...');
  assert.match(out.join(''), /^\r\| Building sandbox image\.\.\. \(0s\)/);
  now += 1000;
  timer.fire();
  assert.match(out.join(''), new RegExp(`\r${SPINNER_FRAMES[1].replace('/', '\\/')} Building sandbox image\\.\\.\\. \\(1s\\)`));
  p.update('Waiting for the app...');
  assert.match(out.join(''), /Waiting for the app\.\.\. \(1s\)/);
  p.stop('Sandbox image built in 1s.');
  const joined = out.join('');
  assert.match(joined, /\r +\r/); // line cleared with spaces
  assert.ok(joined.endsWith('Sandbox image built in 1s.\n'));
  assert.equal(p.running, false);
});

test('progress (non-TTY): message once, then a status line every 10s, no carriage returns', () => {
  const out = [];
  const timer = fakeTimer();
  let now = 0;
  const p = new Progress({
    write: (s) => out.push(s), enabled: false, statusIntervalMs: 10_000,
    now: () => now, setIntervalFn: timer.set, clearIntervalFn: timer.clear,
  });
  p.start('Building sandbox image...');
  assert.deepEqual(out, ['Building sandbox image...\n']);
  now += 5000;
  timer.fire();
  assert.deepEqual(out, ['Building sandbox image...\n']); // too soon for a status line
  now += 5000;
  timer.fire();
  assert.deepEqual(out, ['Building sandbox image...\n', 'Building sandbox image... (10s)\n']);
  assert.ok(!out.join('').includes('\r'));
  p.stop();
  assert.equal(p.running, false);
});

test('progress: stop without start is a no-op; starting twice restarts cleanly', () => {
  const out = [];
  const p = new Progress({ write: (s) => out.push(s), enabled: false });
  p.stop();
  assert.deepEqual(out, []);
  p.start('one');
  p.start('two');
  assert.deepEqual(out, ['one\n', 'two\n']);
  p.stop();
});

test('runSandbox: spinner is emitted during a slow Docker build and the build time is reported', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vv-progress-'));
  mkdirSync(join(dir, 'apps', 'web'), { recursive: true });
  writeFileSync(join(dir, 'package.json'), JSON.stringify({
    private: true, workspaces: ['apps/*'],
  }));
  writeFileSync(join(dir, 'package-lock.json'), '{}');
  writeFileSync(join(dir, 'apps', 'web', 'package.json'), JSON.stringify({
    name: 'web', dependencies: { express: '4' }, main: 'server.js',
  }));
  writeFileSync(join(dir, 'apps', 'web', 'server.js'), 'require("express")().listen(3000);');
  const out = [];
  const logs = [];
  const spinner = new Progress({
    write: (s) => out.push(s), enabled: true, intervalMs: 50,
  });
  const fakeExec = async (cmd, args) => {
    if (args[0] === '--version') return { code: 0, stdout: 'Docker version 27', stderr: '', error: null };
    if (args[0] === 'info') return { code: 0, stdout: '27', stderr: '', error: null };
    if (args[0] === 'build') {
      await new Promise((r) => setTimeout(r, 600)); // Bilal's complaint: long silent build
      return { code: 0, stdout: '', stderr: '', error: null };
    }
    return { code: 0, stdout: '', stderr: '', error: null };
  };
  const result = await runSandbox({
    repoPath: dir, checkOnly: true, exec: fakeExec, progress: spinner,
    fetchImpl: async () => ({ status: 200 }), log: (l) => logs.push(l),
  });
  assert.equal(result.stack, 'express');
  const spinnerText = out.join('');
  assert.match(spinnerText, /Building sandbox image/);
  assert.match(spinnerText, /\(0s\)/); // ticked during the 600ms build
  assert.match(logs.join('\n'), /Sandbox image built in \d+s\./);
});

test('runSandbox: unusually-long build warns, then times out with a clean reason', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vv-build-timeout-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({
    name: 'app', main: 'server.js', dependencies: { express: '4' },
  }));
  writeFileSync(join(dir, 'package-lock.json'), '{}');
  writeFileSync(join(dir, 'server.js'), 'require("express")().listen(3000);');
  const out = [];
  const spinner = new Progress({ write: (s) => out.push(s), enabled: true, intervalMs: 20 });
  const fakeExec = async (cmd, args, opts) => {
    if (args[0] === '--version') return { code: 0, stdout: 'Docker version 27', stderr: '', error: null };
    if (args[0] === 'info') return { code: 0, stdout: '27', stderr: '', error: null };
    if (args[0] === 'build') {
      assert.equal(opts.timeoutMs, 300); // the cap is passed to the build
      await new Promise((r) => setTimeout(r, 300));
      return { code: null, stdout: '', stderr: '', timedOut: true,
        error: new Error('command timed out after 0s') };
    }
    return { code: 0, stdout: '', stderr: '', error: null };
  };
  await assert.rejects(
    runSandbox({
      repoPath: dir, checkOnly: true, exec: fakeExec, progress: spinner,
      buildTimeoutMs: 300, buildWarnMs: 50,
      fetchImpl: async () => ({ status: 200 }), log: () => {},
    }),
    /Docker image build timed out after 0s and was stopped/,
  );
  assert.match(out.join(''), /taking unusually long/);
});
