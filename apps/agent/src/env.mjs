import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Env handling for the sandbox: only variable *names* listed in the repo's
 * .env.example are passed, always with dummy values. Real values from the
 * local process environment are never read, passed, or uploaded.
 */
export function parseEnvExampleNames(text) {
  const names = [];
  for (const line of String(text).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (match && !names.includes(match[1])) names.push(match[1]);
  }
  return names;
}

export function dummyValueFor(name) {
  const upper = name.toUpperCase();
  if (upper === 'PORT') return '3000';
  if (upper === 'HOST' || upper === 'HOSTNAME') return '0.0.0.0';
  if (/(^|_)(DATABASE_URL|REDIS_URL|MONGO.*_URI|.*_URL|.*_URI)$/.test(upper)) {
    return 'http://127.0.0.1:9/dummy';
  }
  if (/(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE|CREDENTIAL)/.test(upper)) {
    return 'dummy-not-a-real-secret';
  }
  if (/^(NODE_ENV|APP_ENV|ENVIRONMENT)$/.test(upper)) return 'production';
  if (/(^|_)(DEBUG|ENABLED|DISABLED|FLAG)$/.test(upper)) return 'false';
  return 'dummy';
}

export function sandboxEnv(repoDir, appDir = null) {
  // Root .env.example plus the chosen monorepo app's own, names only.
  const names = [];
  for (const dir of [repoDir, appDir].filter(Boolean)) {
    const examplePath = join(dir, '.env.example');
    if (!existsSync(examplePath)) continue;
    for (const name of parseEnvExampleNames(readFileSync(examplePath, 'utf8')))
      if (!names.includes(name)) names.push(name);
  }
  const env = {};
  for (const name of names) env[name] = dummyValueFor(name);
  // Fixed sandbox values always win.
  env.NODE_ENV = 'production';
  env.PORT = '3000';
  env.HOST = '0.0.0.0';
  env.HOME = '/tmp';
  return env;
}
