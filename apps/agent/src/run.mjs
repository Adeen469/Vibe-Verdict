import { randomBytes } from 'node:crypto';
import {
  copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync,
  readdirSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
// Relative import so the monorepo works before workspace linking; the
// package.json dependency declares @vibe-verdict/adapters for packaging.
import { DOCKERIGNORE, detectRepo, planFor } from '../../../packages/adapters/src/index.mjs';
import {
  NO_DOCKER_MESSAGE, buildDockerBuildArgs, buildDockerRunArgs,
  cleanContainerLogs, cleanDockerBuildFailure, containerState,
  dockerStatus, execCapture, waitForHealth,
} from './docker.mjs';
import { sandboxEnv } from './env.mjs';
import { createProgress } from './progress.mjs';

const EXCLUDED_DIRS = new Set(['.git', 'node_modules', '.next', 'dist', 'build', '.turbo', '.cache', '.wrangler']);

// Image build budget: a healthy build is ~2-3 min (Bilal's first was
// 139s). Past BUILD_WARN_MS the spinner says so honestly; at
// BUILD_TIMEOUT_MS the build is stopped with a clean reason instead of
// spinning forever (the apt-get hang ran past 907s on 2026-12-12).
export const BUILD_WARN_MS = 180_000;
export const BUILD_TIMEOUT_MS = 480_000;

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

/** Clear, honest "cannot sandbox this" — reported as Blocked, not a crash. */
export class SandboxBlockedError extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'SandboxBlockedError';
    this.isBlocked = true;
  }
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
  healthTimeoutMs = null,
  checkOnly = false,
  exec = execCapture,
  fetchImpl = fetch,
  log = console.log,
  onReady = null,
  progress = null,
  buildTimeoutMs = BUILD_TIMEOUT_MS,
  buildWarnMs = BUILD_WARN_MS,
} = {}) {
  const repoDir = resolve(repoPath ?? '');
  if (!repoPath || !existsSync(repoDir) || !statSync(repoDir).isDirectory()) {
    throw new Error(`repo path is not a directory: ${repoPath}`);
  }
  if (!Number.isInteger(hostPort) || hostPort < 1024 || hostPort > 65535) {
    throw new Error('--port must be an integer between 1024 and 65535');
  }

  const repo = detectRepo(repoDir);
  for (const line of repo.logLines) log(line);
  if (repo.blockedReason) throw new SandboxBlockedError(repo.blockedReason);
  const detection = repo.detection;
  const plan = planFor(detection, detection.pkg ?? {}, detection.fileList, {
    appDir: repo.appDir,
    installDir: repo.installDir,
    packageManager: repo.packageManager,
    hasLockfile: repo.hasLockfile,
  });
  if (!plan.dockerfile) {
    if (plan.blockedReason) throw new SandboxBlockedError(plan.blockedReason);
    throw new Error(
      `unsupported stack (${detection.reasons.join('; ')}). ` +
        'Supported: Node, React+Vite, Next.js, Express, Cloudflare Worker ' +
        '(wrangler), Flask, Django, FastAPI — single app or monorepo ' +
        '(workspaces / apps/*).',
    );
  }
  log(`Detected stack: ${plan.stack}${repo.appDir ? ` in ${repo.appDir}` : ''} (${detection.reasons.join('; ')})`);
  log(`Start command: ${plan.startCommand}`);
  const detail = repo.mode === 'monorepo'
    ? `Monorepo (${repo.monorepo.type}): ran ${repo.appDir} [${plan.stack}]; ` +
      `candidates: ${repo.monorepo.candidates.map((c) => `${c.dir} [${c.stack}]`).join(', ')}` +
      (repo.monorepo.skipped.length
        ? `; skipped: ${repo.monorepo.skipped.map((c) => `${c.dir} (${c.runnable ? 'lower precedence' : c.why})`).join('; ')}`
        : '')
    : `Single app at the repo root [${plan.stack}].`;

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
    const buildProgress = progress ?? createProgress();
    buildProgress?.start('Building sandbox image (pulling base image, installing deps)...');
    const warnTimer = setTimeout(() => {
      buildProgress?.update(
        'Building sandbox image — taking unusually long (slow network?); ' +
        `will stop at ${Math.round(buildTimeoutMs / 1000)}s...`);
    }, buildWarnMs);
    let build;
    try {
      build = await exec(
        'docker',
        buildDockerBuildArgs({ image, dockerfilePath: join(stagingDir, 'Dockerfile'), contextDir: stagingDir }),
        { timeoutMs: buildTimeoutMs },
      );
    } finally {
      clearTimeout(warnTimer);
      buildProgress?.stop();
    }
    if (build.timedOut) {
      throw new Error(
        `Docker image build timed out after ${Math.round(buildTimeoutMs / 1000)}s and was stopped. ` +
        'This usually means a very slow network (base image / dependency download) ' +
        'or a hung build step. Check your connection and Docker Desktop, then re-run — ' +
        'already-downloaded layers/packages are cached, so the retry is faster.');
    }
    if (build.error || build.code !== 0) {
      // Buildkit writes progress to stderr and the error can be in either
      // stream; clean both together so the failing step is never cut off.
      throw new Error(cleanDockerBuildFailure(
        `${build.stdout ?? ''}\n${build.stderr ?? ''}`.trim() || build.error?.message || ''));
    }
    if (buildProgress) log(`Sandbox image built in ${buildProgress.elapsedSeconds()}s.`);

    const run = await exec(
      'docker',
      buildDockerRunArgs({
        image,
        containerName,
        hostPort,
        internalPort: plan.internalPort,
        env: sandboxEnv(repoDir, repo.appDir ? join(repoDir, repo.appDir) : null),
        tmpfs: plan.tmpfs ?? [],
      }),
      { timeoutMs: 30_000 },
    );
    if (run.error || run.code !== 0) {
      throw new Error(`Docker run failed: ${cleanContainerLogs(run.stderr || run.error?.message || '')}`);
    }

    const healthProgress = progress ?? createProgress();
    try {
      healthProgress?.start('Waiting for the sandbox app to answer...');
      await waitForHealth(url, {
        timeoutMs: healthTimeoutMs ?? plan.healthTimeoutMs ?? 60_000, fetchImpl,
        checkAlive: () => containerState(exec, containerName),
      });
    } catch (err) {
      healthProgress?.stop();
      const logs = await exec('docker', ['logs', '--tail', '80', containerName], { timeoutMs: 10_000 });
      const tail = cleanContainerLogs(`${logs.stdout ?? ''}\n${logs.stderr ?? ''}`);
      const where = repo.appDir ? ` (${repo.appDir}, ${plan.stack}, start: ${plan.startCommand})` : '';
      throw new Error(
        `Sandbox app did not start${where}: ${err.message}` +
        (tail ? `\nLast container logs:\n${tail}` : '\nThe container produced no logs.'));
    }
    healthProgress?.stop();
    log(`Sandbox app is up: ${url} (127.0.0.1 only, repo: ${basename(repoDir)})`);
    if (onReady) await onReady({ url, stack: plan.stack, hostPort, appDir: repo.appDir, detail });

    if (!checkOnly) {
      log('Press Ctrl-C to stop and remove the sandbox.');
      await new Promise((resolveSignal) => {
        const done = () => resolveSignal();
        process.once('SIGINT', done);
        process.once('SIGTERM', done);
      });
    }
    return { stack: plan.stack, url, hostPort, appDir: repo.appDir, detail };
  } finally {
    // Always clean up, including on build/health failure or Ctrl-C.
    await exec('docker', ['rm', '--force', containerName], { timeoutMs: 30_000 }).catch(() => {});
    await exec('docker', ['rmi', '--force', image], { timeoutMs: 30_000 }).catch(() => {});
    rmSync(stagingDir, { recursive: true, force: true });
  }
}
