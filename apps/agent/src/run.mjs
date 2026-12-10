import { randomBytes } from 'node:crypto';
import {
  copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync,
  readdirSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
// Relative import so the monorepo works before workspace linking; the
// package.json dependency declares @vibe-verdict/adapters for packaging.
import { DOCKERIGNORE, detectStackInDir, planFor } from '../../../packages/adapters/src/index.mjs';
import {
  NO_DOCKER_MESSAGE, buildDockerBuildArgs, buildDockerRunArgs,
  dockerStatus, execCapture, waitForHealth,
} from './docker.mjs';
import { sandboxEnv } from './env.mjs';

const EXCLUDED_DIRS = new Set(['.git', 'node_modules', '.next', 'dist', 'build', '.turbo', '.cache']);

/** Paths that must never be copied into the sandbox build context. */
export function isExcludedPath(relPath, isDirectory) {
  const parts = relPath.split(/[\\/]/);
  const name = parts[parts.length - 1];
  if (isDirectory) return EXCLUDED_DIRS.has(name);
  if (name === '.env.example') return false;
  if (name === '.env' || name.startsWith('.env.')) return true;
  if (/\.(pem|key|p12|pfx)$/i.test(name)) return true;
  if (name === '.npmrc') return true;
  return false;
}

/**
 * Copy the repo to a temp staging dir, excluding secrets, .git,
 * node_modules and symlinks (a symlink could point outside the repo).
 * The generated Dockerfile/.dockerignore then overwrite any in the repo.
 */
export function stageRepo(repoDir, stagingDir) {
  mkdirSync(stagingDir, { recursive: true });
  const walk = (srcDir, relBase) => {
    for (const entry of readdirSync(srcDir)) {
      const src = join(srcDir, entry);
      const rel = relBase ? `${relBase}/${entry}` : entry;
      const stat = lstatSync(src);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        if (isExcludedPath(rel, true)) continue;
        mkdirSync(join(stagingDir, rel), { recursive: true });
        walk(src, rel);
      } else if (stat.isFile()) {
        if (isExcludedPath(rel, false)) continue;
        copyFileSync(src, join(stagingDir, rel));
      }
    }
  };
  walk(repoDir, '');
}

export class NoDockerError extends Error {
  constructor() {
    super(NO_DOCKER_MESSAGE);
    this.name = 'NoDockerError';
    this.exitCode = 2;
  }
}

/**
 * Build + run a repo in the capped Docker sandbox, wait for health, then
 * either hold until SIGINT/SIGTERM (default) or, with checkOnly, clean up
 * immediately. Container, image and staging dir are always removed.
 */
export async function runSandbox({
  repoPath,
  hostPort = 4173,
  healthTimeoutMs = 60_000,
  checkOnly = false,
  exec = execCapture,
  fetchImpl = fetch,
  log = console.log,
  onReady = null,
} = {}) {
  const repoDir = resolve(repoPath ?? '');
  if (!repoPath || !existsSync(repoDir) || !statSync(repoDir).isDirectory()) {
    throw new Error(`repo path is not a directory: ${repoPath}`);
  }
  if (!Number.isInteger(hostPort) || hostPort < 1024 || hostPort > 65535) {
    throw new Error('--port must be an integer between 1024 and 65535');
  }

  const detection = detectStackInDir(repoDir);
  const plan = planFor(detection, detection.pkg ?? {}, detection.fileList);
  if (!plan.dockerfile) {
    throw new Error(
      `unsupported stack (${detection.reasons.join('; ')}). ` +
        'Supported: Node, React+Vite, Next.js, Express, Flask, Django, FastAPI.',
    );
  }
  log(`Detected stack: ${plan.stack} (${detection.reasons.join('; ')})`);
  log(`Start command: ${plan.startCommand}`);

  const docker = await dockerStatus(exec);
  if (!docker.available || !docker.daemonReachable) throw new NoDockerError();

  const suffix = `${process.pid}-${randomBytes(4).toString('hex')}`;
  const containerName = `vibe-verdict-sandbox-${suffix}`;
  const image = `vibe-verdict-sandbox:${suffix}`;
  const stagingDir = mkdtempSync(join(tmpdir(), 'vibe-verdict-'));
  const url = `http://127.0.0.1:${hostPort}/`;
  try {
    stageRepo(repoDir, stagingDir);
    writeFileSync(join(stagingDir, 'Dockerfile'), plan.dockerfile);
    writeFileSync(join(stagingDir, '.dockerignore'), DOCKERIGNORE);

    log('Building sandbox image (caps: 2 CPU, 4g RAM, 256 PIDs, read-only rootfs)...');
    const build = await exec(
      'docker',
      buildDockerBuildArgs({ image, dockerfilePath: join(stagingDir, 'Dockerfile'), contextDir: stagingDir }),
      { timeoutMs: 600_000 },
    );
    if (build.error || build.code !== 0) {
      throw new Error(`docker build failed:\n${(build.stderr || build.stdout || build.error?.message || '').slice(-2000)}`);
    }

    const run = await exec(
      'docker',
      buildDockerRunArgs({
        image,
        containerName,
        hostPort,
        internalPort: plan.internalPort,
        env: sandboxEnv(repoDir),
      }),
      { timeoutMs: 30_000 },
    );
    if (run.error || run.code !== 0) {
      throw new Error(`docker run failed: ${(run.stderr || run.error?.message || '').slice(-1000)}`);
    }

    try {
      await waitForHealth(url, { timeoutMs: healthTimeoutMs, fetchImpl });
    } catch (err) {
      const logs = await exec('docker', ['logs', '--tail', '50', containerName], { timeoutMs: 10_000 });
      const tail = `${logs.stdout}${logs.stderr}`.slice(-2000);
      throw new Error(`${err.message}${tail ? `\n--- container logs (tail) ---\n${tail}` : ''}`);
    }
    log(`Sandbox app is up: ${url} (127.0.0.1 only, repo: ${basename(repoDir)})`);
    if (onReady) await onReady({ url, stack: plan.stack, hostPort });

    if (!checkOnly) {
      log('Press Ctrl-C to stop and remove the sandbox.');
      await new Promise((resolveSignal) => {
        const done = () => resolveSignal();
        process.once('SIGINT', done);
        process.once('SIGTERM', done);
      });
    }
    return { stack: plan.stack, url, hostPort };
  } finally {
    // Always clean up, including on build/health failure or Ctrl-C.
    await exec('docker', ['rm', '--force', containerName], { timeoutMs: 30_000 }).catch(() => {});
    await exec('docker', ['rmi', '--force', image], { timeoutMs: 30_000 }).catch(() => {});
    rmSync(stagingDir, { recursive: true, force: true });
  }
}
