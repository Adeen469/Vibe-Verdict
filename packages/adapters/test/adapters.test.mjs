import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { DOCKERIGNORE, detectFromPackageJson, detectStackInDir, planFor } from '../src/index.mjs';

test('detects next, react-vite, express, node, unknown', () => {
  assert.equal(detectFromPackageJson({ dependencies: { next: '15', react: '19' } }).stack, 'next');
  assert.equal(
    detectFromPackageJson({ dependencies: { react: '19' }, devDependencies: { vite: '6' } }).stack,
    'react-vite',
  );
  assert.equal(detectFromPackageJson({ dependencies: { express: '4' } }).stack, 'express');
  assert.equal(detectFromPackageJson({ dependencies: {} }).stack, 'node');
  assert.equal(detectFromPackageJson(null).stack, 'unknown');
});

test('precedence: next beats express, vite beats express', () => {
  assert.equal(detectFromPackageJson({ dependencies: { next: '15', express: '4' } }).stack, 'next');
  assert.equal(
    detectFromPackageJson({ dependencies: { vite: '6', react: '19', express: '4' } }).stack,
    'react-vite',
  );
});

test('package manager from lockfile', () => {
  assert.equal(detectFromPackageJson({}, ['pnpm-lock.yaml']).packageManager, 'pnpm');
  assert.equal(detectFromPackageJson({}, ['yarn.lock']).packageManager, 'yarn');
  const npm = detectFromPackageJson({}, ['package-lock.json']);
  assert.equal(npm.packageManager, 'npm');
  assert.equal(npm.hasLockfile, true);
});

test('dockerfile: next builds, non-root, port 3000, ignore-scripts', () => {
  const pkg = { dependencies: { next: '15' }, scripts: { build: 'next build', start: 'next start' } };
  const plan = planFor(detectFromPackageJson(pkg, ['package-lock.json']), pkg, ['package-lock.json']);
  assert.match(plan.dockerfile, /FROM node:22-alpine/);
  assert.match(plan.dockerfile, /npm ci --ignore-scripts/);
  assert.match(plan.dockerfile, /RUN npm run build/);
  assert.match(plan.dockerfile, /USER node/);
  assert.match(plan.dockerfile, /EXPOSE 3000/);
  assert.equal(plan.startCommand, './node_modules/.bin/next start -H 0.0.0.0 -p 3000');
  assert.equal(plan.internalPort, 3000);
});

test('dockerfile: react-vite uses vite preview; express uses entry file', () => {
  const vitePkg = { dependencies: { react: '19' }, devDependencies: { vite: '6' }, scripts: { build: 'vite build' } };
  const vitePlan = planFor(detectFromPackageJson(vitePkg, []), vitePkg, []);
  assert.match(vitePlan.startCommand, /vite preview --host 0\.0\.0\.0 --port 3000/);
  assert.match(vitePlan.dockerfile, /npm install --ignore-scripts/);

  const expressPkg = { dependencies: { express: '4' }, main: 'server.js' };
  const expressPlan = planFor(detectFromPackageJson(expressPkg, []), expressPkg, ['server.js']);
  assert.equal(expressPlan.startCommand, 'node server.js');
  assert.equal(expressPlan.buildCommand, null);
});

test('unknown stack has no plan', () => {
  const plan = planFor(detectFromPackageJson(null), {}, []);
  assert.equal(plan.dockerfile, null);
  assert.equal(plan.startCommand, null);
});

test('detectStackInDir reads package.json and src entries', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vv-adapters-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ dependencies: { express: '4' } }));
  mkdirSync(join(dir, 'src'));
  writeFileSync(join(dir, 'src', 'index.js'), '');
  const detection = detectStackInDir(dir);
  assert.equal(detection.stack, 'express');
  assert.ok(detection.fileList.includes('src/index.js'));
});

test('dockerignore excludes env files but keeps the example', () => {
  assert.match(DOCKERIGNORE, /^\.env$/m);
  assert.match(DOCKERIGNORE, /^!\.env\.example$/m);
  assert.match(DOCKERIGNORE, /^\*\.pem$/m);
});
