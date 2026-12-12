import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { detectRepo, parsePnpmWorkspace, planFor } from '../src/index.mjs';

/** Build a temp repo from { 'apps/web/package.json': {...} | 'text' }. */
function repo(files) {
  const dir = mkdtempSync(join(tmpdir(), 'vv-mono-'));
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(join(dir, dirname(rel)), { recursive: true });
    writeFileSync(join(dir, rel), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return dir;
}
const plan = (r) => planFor(r.detection, r.detection.pkg ?? {}, r.detection.fileList, r);

test('npm workspaces: picks apps/web (next), skips packages/ui library, root install', () => {
  const r = detectRepo(repo({
    'package.json': { private: true, workspaces: ['apps/*', 'packages/*'],
      scripts: { build: 'npm -w web run build', test: 'npm test -ws' } },
    'package-lock.json': '{}',
    'apps/web/package.json': { name: 'web', dependencies: { next: '15', react: '19' },
      scripts: { build: 'next build', start: 'next start' } },
    'packages/ui/package.json': { name: 'ui', exports: { '.': './src/index.js' } },
    'packages/ui/src/index.js': 'export const Button = 1;',
  }));
  assert.equal(r.mode, 'monorepo');
  assert.equal(r.appDir, 'apps/web');
  assert.equal(r.installDir, ''); // hoisted deps + lockfile at root
  assert.equal(r.detection.stack, 'next');
  assert.match(r.monorepo.skipped[0].why, /library/);
  const p = plan(r);
  assert.match(p.dockerfile, /COPY \. \.\nRUN --mount=type=cache,target=\/tmp\/\.npm-cache npm ci --ignore-scripts --cache \/tmp\/\.npm-cache/);
  assert.match(p.dockerfile, /ENV PATH=\/app\/apps\/web\/node_modules\/\.bin:\/app\/node_modules\/\.bin:\$PATH/);
  assert.match(p.dockerfile, /WORKDIR \/app\/apps\/web\nRUN npm run build/);
  // PATH-resolved binary (app .bin or hoisted root .bin), never npx/network.
  assert.equal(p.startCommand, 'next start -H 0.0.0.0 -p 3000');
  assert.ok(!p.dockerfile.includes('npx'));
});

test('tie-break: apps/web vite beats apps/api express; log explains the choice', () => {
  const r = detectRepo(repo({
    'package.json': { private: true, workspaces: { packages: ['apps/*'] } },
    'apps/api/package.json': { name: 'api', dependencies: { express: '4' }, main: 'server.js' },
    'apps/api/server.js': '',
    'apps/web/package.json': { name: 'web', dependencies: { react: '19' },
      devDependencies: { vite: '6' }, scripts: { build: 'vite build' } },
  }));
  assert.equal(r.appDir, 'apps/web');
  assert.equal(r.detection.stack, 'react-vite');
  assert.match(r.logLines.join('\n'), /Chosen app: apps\/web/);
  assert.match(r.logLines.join('\n'), /Skipped apps\/api: runnable express, but apps\/web wins/);
});

test('pnpm-workspace.yaml: pnpm root install, express app in services/', () => {
  assert.deepEqual(
    parsePnpmWorkspace("packages:\n  - 'apps/*'\n  - \"services/*\" # api\nonlyBuiltDependencies: []\n"),
    ['apps/*', 'services/*']);
  const r = detectRepo(repo({
    'package.json': { private: true, packageManager: 'pnpm@9.0.0' },
    'pnpm-workspace.yaml': "packages:\n  - 'services/*'\n  - 'packages/*'\n",
    'pnpm-lock.yaml': 'lockfileVersion: 9',
    'services/api/package.json': { name: 'api', dependencies: { express: '4' },
      scripts: { start: 'node server.js' } },
    'services/api/server.js': '',
    'packages/shared/package.json': { name: 'shared', exports: { '.': './index.js' } },
    'packages/shared/index.js': '',
  }));
  assert.equal(r.monorepo.type, 'pnpm workspaces');
  assert.equal(r.appDir, 'services/api');
  assert.equal(r.packageManager, 'pnpm');
  const p = plan(r);
  assert.match(p.dockerfile, /corepack enable && pnpm install --frozen-lockfile --ignore-scripts/);
  assert.match(p.dockerfile, /WORKDIR \/app\/services\/api/);
  assert.equal(p.startCommand, 'node server.js');
});

test('conventional apps/* without workspaces: app installs its own deps', () => {
  const r = detectRepo(repo({
    'README.md': 'no root package.json at all',
    'apps/web/package.json': { name: 'web', dependencies: { express: '4' }, main: 'server.js' },
    'apps/web/package-lock.json': '{}',
    'apps/web/server.js': '',
  }));
  assert.equal(r.mode, 'monorepo');
  assert.equal(r.workspace, false);
  assert.equal(r.installDir, 'apps/web');
  assert.match(plan(r).dockerfile, /RUN --mount=type=cache,target=\/tmp\/\.npm-cache cd apps\/web && npm ci --ignore-scripts/);
});

test('workspace root with orchestration scripts is never plain node (Vibe Verdict regression)', () => {
  const r = detectRepo(repo({
    'package.json': { name: 'vibe-verdict', private: true,
      workspaces: ['apps/web', 'apps/agent', 'packages/adapters'],
      scripts: { build: 'npm -w @vibe-verdict/web run build', test: 'npm -w @vibe-verdict/web test' } },
    'package-lock.json': '{}',
    'apps/web/package.json': { name: '@vibe-verdict/web', type: 'module',
      scripts: { dev: 'wrangler dev', build: 'tsc --noEmit && wrangler deploy --dry-run' },
      devDependencies: { wrangler: '4' } },
    'apps/web/wrangler.toml': 'name = "vibe-verdict"\nmain = "src/index.ts"\n',
    'apps/agent/package.json': { name: 'agent', bin: { 'vibe-agent': 'src/cli.mjs' },
      scripts: { test: 'node --test' } },
    'apps/agent/src/cli.mjs': '',
    'packages/adapters/package.json': { name: 'adapters', exports: { '.': './src/index.mjs' } },
    'packages/adapters/src/index.mjs': '',
  }));
  assert.equal(r.appDir, 'apps/web');
  assert.equal(r.detection.stack, 'cloudflare-worker');
  const p = plan(r);
  assert.match(p.dockerfile, /FROM node:22-slim/); // workerd needs glibc
  assert.match(p.dockerfile, /npm ci --ignore-scripts/); // scripts stay off
  assert.equal(p.buildCommand, null); // never the deploy/typecheck build script
  assert.equal(p.startCommand,
    'wrangler dev --local --port 3000 --ip 0.0.0.0 --persist-to /tmp/wrangler-state');
  assert.deepEqual(p.tmpfs, ['/app/apps/web/.wrangler', '/app/apps/web/node_modules/.mf', '/app/node_modules/.mf']);
  assert.ok(!p.dockerfile.includes('apt-get')); // no apt: it hung 15+ min on Bilal's machine
  assert.match(p.dockerfile, /\/etc\/ssl\/certs\/ca-certificates\.crt.*rootCertificates/); // CA bundle from Node's Mozilla roots, zero network
  assert.match(p.dockerfile, /ENV SSL_CERT_FILE=\/etc\/ssl\/certs\/ca-certificates\.crt/);
  assert.match(p.dockerfile, /XDG_CONFIG_HOME=\/tmp\/.config/);
  assert.ok(!p.dockerfile.includes('node index.js'));
});

test('worker without wrangler dependency: clear Blocked reason, no fake plan', () => {
  const r = detectRepo(repo({
    'package.json': { name: 'w', scripts: { dev: 'wrangler dev' } },
    'wrangler.jsonc': '{ "name": "w" }',
  }));
  assert.equal(r.detection.stack, 'cloudflare-worker');
  const p = plan(r);
  assert.equal(p.dockerfile, null);
  assert.match(p.blockedReason, /Cloudflare Worker app detected/);
  assert.match(p.blockedReason, /"wrangler" is not in its dependencies/);
  assert.match(p.blockedReason, /static audit \+ deployed URL audit/);
});

test('monorepo with no runnable app: Blocked listing every candidate', () => {
  const r = detectRepo(repo({
    'package.json': { private: true, workspaces: ['packages/*'] },
    'packages/a/package.json': { name: 'a', exports: { '.': './index.js' } },
    'packages/a/index.js': '',
    'packages/b/package.json': { name: 'b', scripts: { test: 'node --test' } },
  }));
  assert.equal(r.mode, 'monorepo');
  assert.match(r.blockedReason, /no runnable web app/);
  assert.match(r.blockedReason, /packages\/a/);
  assert.match(r.blockedReason, /packages\/b/);
});

test('python app in a subdirectory runs from its own dir', () => {
  const r = detectRepo(repo({
    'README.md': '',
    'apps/api/requirements.txt': 'fastapi\nuvicorn\n',
    'apps/api/main.py': 'from fastapi import FastAPI\napp = FastAPI()\n',
    'packages/ui/package.json': { name: 'ui', exports: { '.': './index.js' } },
    'packages/ui/index.js': '',
  }));
  assert.equal(r.appDir, 'apps/api');
  assert.equal(r.detection.stack, 'fastapi');
  const p = plan(r);
  assert.match(p.dockerfile, /COPY \. \.\nWORKDIR \/app\/apps\/api\nRUN pip install --no-cache-dir -r requirements\.txt/);
  assert.match(p.startCommand, /uvicorn main:app --host 0\.0\.0\.0 --port 3000/);
});

test('single-app repos are unchanged: root framework wins, plain express stays single', () => {
  const express = detectRepo(repo({
    'package.json': { dependencies: { express: '4' }, main: 'server.js' },
    'server.js': '',
  }));
  assert.equal(express.mode, 'single');
  assert.equal(express.appDir, '');
  assert.equal(plan(express).startCommand, 'node server.js');

  // Root Next app with a packages/ library next to it: still the root app.
  const rootNext = detectRepo(repo({
    'package.json': { dependencies: { next: '15' }, workspaces: ['packages/*'],
      scripts: { build: 'next build' } },
    'packages/ui/package.json': { name: 'ui', exports: { '.': './index.js' } },
    'packages/ui/index.js': '',
  }));
  assert.equal(rootNext.mode, 'single');
  assert.equal(rootNext.detection.stack, 'next');
  assert.equal(plan(rootNext).startCommand, './node_modules/.bin/next start -H 0.0.0.0 -p 3000');
});
