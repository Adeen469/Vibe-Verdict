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
export function buildDockerRunArgs({ image, containerName, hostPort, internalPort = 3000, env = {}, tmpfs = [] }) {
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
  // Extra writable tmpfs paths a plan may need under the read-only rootfs
  // (e.g. wrangler dev's .wrangler bundle dir). Absolute, boring paths only.
  for (const path of tmpfs) {
    if (!/^\/app\/[A-Za-z0-9._/-]+$/.test(path) || path.includes('..')) {
      throw new Error(`invalid sandbox tmpfs path: ${path}`);
    }
    // mode=1777 so the non-root app user can write it (like /tmp).
    args.push('--tmpfs', `${path}:rw,noexec,nosuid,size=256m,mode=1777`);
  }
  for (const name of Object.keys(env).sort()) {
    args.push('--env', `${name}=${env[name]}`);
  }
  args.push(image);
  return args;
}

export function buildDockerBuildArgs({ image, dockerfilePath, contextDir }) {
  return ['build', '--tag', image, '--file', dockerfilePath, contextDir];
}

/**
 * Run a command, capturing output. Never throws on nonzero exit.
 * On timeout the child is killed AND the promise resolves after a short
 * grace period even if 'close' never fires — killing the `docker` CLI on
 * Windows does not reliably end the wait (Bilal's build spinner ran to
 * 907s although the build timeout was 600s), so the timeout must not
 * depend on the child cooperating. Result then has timedOut: true.
 */
export function execCapture(cmd, args, { timeoutMs = 120_000, env, killGraceMs = 5_000 } = {}) {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let child;
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(graceTimer);
      resolve(result);
    };
    try {
      child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], ...(env ? { env } : {}) });
    } catch (err) {
      resolve({ code: null, stdout, stderr, error: err, timedOut: false });
      return;
    }
    let graceTimer = null;
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch { /* already gone */ }
      graceTimer = setTimeout(() => {
        done({
          code: null, stdout, stderr, timedOut: true,
          error: new Error(`command timed out after ${Math.round(timeoutMs / 1000)}s`),
        });
      }, killGraceMs);
    }, timeoutMs);
    child.stdout.on('data', (d) => { if (stdout.length < 1_000_000) stdout += d; });
    child.stderr.on('data', (d) => { if (stderr.length < 1_000_000) stderr += d; });
    child.on('error', (err) => {
      done({ code: null, stdout, stderr, error: err, timedOut: false });
    });
    child.on('close', (code) => {
      // If we already passed the timeout, report it as a timeout even
      // though the kill produced a close event.
      const timedOut = graceTimer !== null;
      done({
        code: timedOut ? null : code, stdout, stderr, timedOut,
        error: timedOut
          ? new Error(`command timed out after ${Math.round(timeoutMs / 1000)}s`)
          : null,
      });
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

/**
 * Is the sandbox container still running? Returns {running, exitCode}.
 * A failed inspect is treated as "unknown, keep waiting" (running=true) so
 * a flaky docker CLI never kills a healthy boot.
 */
export async function containerState(exec, containerName) {
  const out = await exec(
    'docker',
    ['inspect', '--format', '{{.State.Running}} {{.State.ExitCode}}', containerName],
    { timeoutMs: 10_000 },
  );
  if (out.error || out.code !== 0) return { running: true, exitCode: null };
  const [running, exitCode] = String(out.stdout ?? '').trim().split(/\s+/);
  return { running: running === 'true', exitCode: exitCode ?? null };
}

/**
 * Poll until the app answers HTTP (any status) or the timeout expires.
 * Fail fast: if `checkAlive` reports the container exited, stop waiting
 * immediately instead of burning the whole health timeout (Bilal's Worker
 * container exited in seconds; the agent still waited 120s).
 */
export async function waitForHealth(url, {
  timeoutMs = 60_000, intervalMs = 500, fetchImpl = fetch, checkAlive = null,
} = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  let lastAliveCheck = 0;
  while (Date.now() < deadline) {
    try {
      await fetchImpl(url, { signal: AbortSignal.timeout(2_000), redirect: 'manual' });
      return true;
    } catch (err) {
      lastError = err;
      if (checkAlive && Date.now() - lastAliveCheck >= 2_000) {
        lastAliveCheck = Date.now();
        const state = await checkAlive().catch(() => ({ running: true }));
        if (state && state.running === false) {
          throw new Error(
            `container exited (code ${state.exitCode ?? 'unknown'}) before the app answered at ${url}`,
          );
        }
      }
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  }
  throw new Error(
    `app did not respond at ${url} within ${Math.round(timeoutMs / 1000)}s` +
      (lastError ? ` (last error: ${lastError.cause?.message ?? lastError.message})` : ''),
  );
}

// --- Clean failure messages (2026-12-11) -----------------------------------
// The first real run reported "#10 11.69 up to date, audited 6 packages…
// npm notice New major version…" — buildkit noise with the actual error cut
// off. These helpers extract the failing step and its real output only.

const ANSI = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const NOISE = [
  /^npm (notice|warn)\b/i,
  /\baudited \d+ packages?\b/i,
  /^found 0 vulnerabilities/i,
  /^(up to date|added \d+ packages?|changed \d+ packages?)/i,
  /packages are looking for funding/i,
  /^run `npm fund`/i,
  /^(DONE|CACHED|ERROR)\b/,
  /^=>/,
  /^(transferring|sha256:|naming to|unpacking|resolving|load (build|metadata)|auth|library\/)/i,
  /^\[internal\]/,
  /^#\d+\s+\d+\.\d+s?$/,
  /^[\s.\-_=|>]*$/,
  /New (major )?version of npm available/i,
  /^(Changelog|To update run):/i,
];

function meaningful(lines, maxLines = 14) {
  const out = [];
  for (const raw of lines) {
    const line = raw.replace(ANSI, '').trim();
    if (!line || NOISE.some((re) => re.test(line))) continue;
    if (out[out.length - 1] !== line) out.push(line);
  }
  return out.slice(-maxLines);
}

function capText(lines, maxChars) {
  const kept = [...lines];
  while (kept.length > 1 && kept.join('\n').length > maxChars) kept.shift();
  const text = kept.join('\n');
  return text.length > maxChars ? `${text.slice(0, maxChars - 1)}…` : text;
}

/**
 * Turn raw `docker build` output into
 * "Docker build failed at `npm run build`:\n<real error lines>".
 * Buildkit step prefixes/timestamps, npm notices and progress are stripped;
 * only the failing step's output is kept when the step can be identified.
 */
export function cleanDockerBuildFailure(output, { maxChars = 850 } = {}) {
  const lines = String(output ?? '').replace(ANSI, '').split(/\r?\n/);
  let stepId = null;
  let command = null;
  let exitCode = null;
  for (const line of lines) {
    const m = line.match(/#(\d+)\s+ERROR:?\s+process "([^"]+)"/)
      ?? line.match(/failed to solve:.*process "([^"]+)"/);
    if (m) {
      if (m.length === 3) { stepId = m[1]; command = m[2]; } else { command = m[1]; }
      exitCode = line.match(/exit code:?\s*(\d+)/)?.[1] ?? exitCode;
    }
    const stepError = line.match(/^#(\d+)\s+ERROR\b/);
    if (stepError && !stepId) stepId = stepError[1];
  }
  if (command) command = command.replace(/^\/bin\/sh -c\s+/, '').replace(/^sh -c\s+/, '').trim();

  let body = [];
  if (stepId) {
    for (const line of lines) {
      const m = line.match(new RegExp(`^#${stepId}\\s+(.*)$`));
      if (!m) continue;
      let rest = m[1].trim();
      if (/^\[\d+\/\d+\]/.test(rest)) { // "[7/7] RUN npm run build"
        if (!command) command = rest.replace(/^\[\d+\/\d+\]\s+(RUN|COPY|WORKDIR)\s+/, '').trim();
        continue;
      }
      rest = rest.replace(/^\d+\.\d+\s+/, ''); // buildkit timestamp
      body.push(rest);
    }
    body = meaningful(body);
  }
  if (!body.length) {
    // No buildkit step structure (plain builder, daemon error, timeout):
    // keep the last meaningful lines, prefixes stripped.
    body = meaningful(lines.map((l) => l.replace(/^#\d+\s+(\d+\.\d+\s+)?/, ''))
      .filter((l) => !/failed to solve|did not complete successfully/i.test(l)));
  }
  const head = command
    ? `Docker build failed at \`${command}\`${exitCode ? ` (exit code ${exitCode})` : ''}`
    : 'Docker build failed';
  const text = capText(body, maxChars);
  return text ? `${head}:\n${text}` : `${head} (no error output captured).`;
}

/** Last meaningful container log lines, ANSI/noise stripped, capped. */
export function cleanContainerLogs(output, { maxChars = 700 } = {}) {
  return capText(meaningful(String(output ?? '').split(/\r?\n/), 12), maxChars);
}
