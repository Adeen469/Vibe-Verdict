import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export function configDir(homeDir = homedir()) {
  return join(homeDir, '.vibe-verdict');
}

export function configPath(homeDir = homedir()) {
  return join(configDir(homeDir), 'agent.json');
}

/**
 * Persist pairing config (including the agent token) with owner-only
 * permissions: directory 0700, file 0600. The token is never printed.
 */
export function saveConfig(config, homeDir = homedir()) {
  const dir = configDir(homeDir);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { chmodSync(dir, 0o700); } catch { /* best effort on non-POSIX */ }
  const path = configPath(homeDir);
  writeFileSync(path, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
  try { chmodSync(path, 0o600); } catch { /* best effort on non-POSIX */ }
  return path;
}

export function loadConfig(homeDir = homedir()) {
  const path = configPath(homeDir);
  if (!existsSync(path)) return null;
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return null;
  }
}
