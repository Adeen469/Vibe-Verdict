import { spawn } from 'node:child_process';

export const SANDBOX_CAPS = Object.freeze({
  cpus: '2',
  memory: '4g',
  pidsLimit: '256',
});

/**
 * Exact `docker run` argv for the sandbox. Pure function so the security
 * caps are unit-testable without Docker installed.
 */
export function buildDockerRunArgs({ image, containerName, hostPort, internalPort = 3000, env = {} }) {
  const args = [
    'run',
    '--detach',
    '--name', containerName,
    `--cpus=${SANDBOX_CAPS.cpus}`,
    `--memory=${SANDBOX_CAPS.memory}`,
    // Swap capped at the memory limit so the cap cannot be bypassed via swap.
    `--memory-swap=${SANDBOX_CAPS.memory}`,
    `--pids-limit=${SANDBOX_CAPS.pidsLimit}`,
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--read-only',
    '--tmpfs', '/tmp:rw,noexec,nosuid,size=256m',
    // Loopback only: the sandbox app is never reachable from the LAN.
    '--publish', `127.0.0.1:${hostPort}:${internalPort}`,
  ];
  for (const name of Object.keys(env).sort()) {
    args.push('--env', `${name}=${env[name]}`);
  }
  args.push(image);
  return args;
}

export function buildDockerBuildArgs({ image, dockerfilePath, contextDir }) {
  return ['build', '--tag', image, '--file', dockerfilePath, contextDir];
}

/** Run a command, capturing output. Never throws on nonzero exit. */
export function execCapture(cmd, args, { timeoutMs = 120_000, env } = {}) {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let child;
    try {
      child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], ...(env ? { env } : {}) });
    } catch (err) {
      resolve({ code: null, stdout, stderr, error: err });
      return;
    }
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.stdout.on('data', (d) => { if (stdout.length < 1_000_000) stdout += d; });
    child.stderr.on('data', (d) => { if (stderr.length < 1_000_000) stderr += d; });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ code: null, stdout, stderr, error: err });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr, error: null });
    });
  });
}

export async function dockerStatus(exec = execCapture) {
  const version = await exec('docker', ['--version'], { timeoutMs: 10_000 });
  if (version.error || version.code !== 0) {
    return { available: false, version: null, daemonReachable: false };
  }
  const info = await exec('docker', ['info', '--format', '{{.ServerVersion}}'], { timeoutMs: 15_000 });
  return {
    available: true,
    version: version.stdout.trim(),
    daemonReachable: !info.error && info.code === 0,
  };
}

export const NO_DOCKER_MESSAGE = [
  'Docker is not available, so complete sandbox testing cannot run.',
  'Partial audit only: static checks can still run, but browser, performance,',
  'load/stress, disaster and endpoint-security tests require the Docker sandbox.',
  'Install Docker (https://docs.docker.com/get-docker/), make sure the daemon',
  'is running, then re-run. Run `vibe-agent doctor` to verify.',
].join('\n');

/** Poll until the app answers HTTP (any status) or the timeout expires. */
export async function waitForHealth(url, { timeoutMs = 60_000, intervalMs = 500, fetchImpl = fetch } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      await fetchImpl(url, { signal: AbortSignal.timeout(2_000), redirect: 'manual' });
      return true;
    } catch (err) {
      lastError = err;
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  }
  throw new Error(
    `app did not respond at ${url} within ${Math.round(timeoutMs / 1000)}s` +
      (lastError ? ` (last error: ${lastError.cause?.message ?? lastError.message})` : ''),
  );
}
