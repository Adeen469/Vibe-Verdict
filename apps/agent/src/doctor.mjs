import { NO_DOCKER_MESSAGE, dockerStatus } from './docker.mjs';
import { loadConfig } from './config.mjs';

/** Report node/docker availability. Returns a process exit code. */
export async function runDoctor({ log = console.log, homeDir } = {}) {
  let ok = true;
  const nodeMajor = Number(process.versions.node.split('.')[0]);
  log(`node: ${process.version}${nodeMajor >= 18 ? ' (ok)' : ' (too old, need >= 18)'}`);
  if (nodeMajor < 18) ok = false;

  const docker = await dockerStatus();
  if (!docker.available) {
    log('docker: not found on PATH');
    log(NO_DOCKER_MESSAGE);
    ok = false;
  } else if (!docker.daemonReachable) {
    log(`docker: ${docker.version}, but the daemon is not reachable (is Docker running?)`);
    log(NO_DOCKER_MESSAGE);
    ok = false;
  } else {
    log(`docker: ${docker.version} (daemon reachable)`);
  }

  const config = loadConfig(homeDir);
  log(config?.server ? `paired: yes (${config.server})` : 'paired: no (run `vibe-agent pair <code> --server <url>`)');
  return ok ? 0 : 1;
}
