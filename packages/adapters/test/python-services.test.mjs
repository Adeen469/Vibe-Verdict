import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  appEnvForServices, detectPython, detectServices, detectStackInDir,
  parsePythonDeps, planFor, pythonStartCommand, serviceRunArgs,
} from '../src/index.mjs';

test('detects flask/django/fastapi/python', () => {
  assert.equal(detectPython(['app.py', 'requirements.txt'], 'flask==3.0\ngunicorn').stack, 'flask');
  assert.equal(detectPython(['manage.py'], '').stack, 'django');
  assert.equal(detectPython(['main.py'], 'fastapi\nuvicorn').stack, 'fastapi');
  assert.equal(detectPython(['main.py'], '').stack, 'python');
  assert.equal(detectPython(['index.html'], ''), null);
  assert.ok(parsePythonDeps('"django>=5",\n# comment\npsycopg2-binary').has('psycopg2-binary'));
});

test('python start commands + dockerfile non-root', () => {
  const flask = detectPython(['app.py', 'requirements.txt'], 'flask\ngunicorn');
  assert.match(pythonStartCommand(flask), /gunicorn --bind 0\.0\.0\.0:3000 app:app/);
  const plan = planFor({ stack: 'flask', python: flask, services: [] });
  assert.match(plan.dockerfile, /FROM python:3\.12-slim/);
  assert.match(plan.dockerfile, /pip install --no-cache-dir -r requirements\.txt/);
  assert.match(plan.dockerfile, /USER appuser/);
  const django = detectPython(['manage.py', 'requirements.txt'], 'django');
  assert.match(pythonStartCommand(django), /runserver 0\.0\.0\.0:3000/);
});

test('detectStackInDir falls back to python + services', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vv-py-'));
  writeFileSync(join(dir, 'requirements.txt'), 'fastapi\nuvicorn\nredis\npsycopg2-binary\n');
  writeFileSync(join(dir, 'main.py'), 'from fastapi import FastAPI\napp = FastAPI()\n');
  const d = detectStackInDir(dir);
  assert.equal(d.stack, 'fastapi');
  assert.deepEqual(d.services.sort(), ['postgres', 'redis']);
});

test('services: detect, capped internal run args, app env', () => {
  assert.deepEqual(detectServices(['mongoose', 'ioredis', 'mysql2', 'pg']).sort(),
    ['mongo', 'mysql', 'postgres', 'redis']);
  const args = serviceRunArgs('postgres', { network: 'vv-net', containerName: 'vibe-postgres' });
  assert.ok(args.includes('--network') && args.includes('vv-net'));
  assert.ok(!args.some((a) => a.startsWith('--publish')));
  assert.ok(args.includes('--cap-drop=ALL'));
  assert.throws(() => serviceRunArgs('oracle', { network: 'n', containerName: 'c' }));
  assert.match(appEnvForServices(['redis']).REDIS_URL, /redis:\/\/vibe-redis:6379/);
});
