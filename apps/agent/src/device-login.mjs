// `vibe-agent login` — OAuth-style device flow (like `gh auth login`).
//
//   1. POST /api/auth/device/code            -> {user_code, verification_uri,
//                                              verification_uri_complete,
//                                              expires_in: 600, interval: 5}
//   2. User opens the verification URL in a browser and authorizes there
//      (Google / GitHub / email login on the website).
//   3. CLI polls POST /api/auth/device/token {device_code} every `interval`
//      seconds: {error:"authorization_pending"} while waiting,
//      {error:"slow_down"} if polling too fast, {error:"invalid_grant"}
//      for a wrong/expired code, {agent_token} on success.
//   4. The agent token is stored in ~/.vibe-verdict/agent.json (mode 0600,
//      merged with any existing config) and is NEVER printed, logged, or
//      returned by these functions.
//
// The server side of this contract is implemented by the website; if the
// live server answers differently, that is a contract discrepancy to
// report, not something to silently work around here.
import { unlinkSync } from 'node:fs';
import { configPath, loadConfig, saveConfig } from './config.mjs';
import { validateServerUrl } from './pair.mjs';

export const DEFAULT_SERVER = 'https://vibe-verdict.qaengineer.workers.dev';
export const DEFAULT_LOGIN_TIMEOUT_MS = 15_000;

async function postJson(fetchImpl, url, body, timeoutMs) {
  let res;
  try {
    res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new Error(`could not reach server: ${err.cause?.message ?? err.message}`);
  }
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON body */ }
  return { res, data };
}

function describeWhoami(body) {
  if (!body || typeof body !== 'object') return 'Logged in (token valid).';
  if (body.ok === true || body.agent === true) return 'Logged in (agent token valid).';
  const email = body.email ?? body.user?.email ?? null;
  if (typeof email === 'string') return `Logged in as ${email}.`;
  return 'Logged in (token valid).';
}

/**
 * Run the device flow. Prints the verification URL + user code and polls
 * until the user authorizes, denies, or the code expires (~10 min).
 * Ctrl-C (SIGINT) stops cleanly when no `signal` is passed in.
 *
 * @returns {{server:string, configPath:string}} on success (token NOT included),
 *          {{cancelled:true}} when the user stops with Ctrl-C.
 * @throws on timeout, denial (invalid_grant), or server/network errors.
 */
export async function deviceLogin({
  server = DEFAULT_SERVER, homeDir, fetchImpl = fetch, log = console.log,
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
  timeoutMs = DEFAULT_LOGIN_TIMEOUT_MS, signal = null,
} = {}) {
  const base = validateServerUrl(server);
  let stopped = false;
  const onSignal = () => { stopped = true; };
  if (!signal) {
    process.once('SIGINT', onSignal);
    process.once('SIGTERM', onSignal);
  } else {
    signal.addEventListener?.('abort', onSignal, { once: true });
  }
  try {
    const { res, data } = await postJson(
      fetchImpl, new URL('/api/auth/device/code', base), {}, timeoutMs);
    if (!res.ok) {
      const detail = typeof data?.error === 'string' ? `: ${data.error.slice(0, 200)}` : '';
      throw new Error(`device login failed to start (HTTP ${res.status})${detail}`);
    }
    const userCode = data?.user_code;
    const verifyUri = data?.verification_uri_complete ?? data?.verification_uri;
    const deviceCode = data?.device_code;
    if (typeof userCode !== 'string' || typeof verifyUri !== 'string' || typeof deviceCode !== 'string') {
      throw new Error('server response did not include a device code (contract mismatch: expected user_code, verification_uri, device_code)');
    }
    const expiresIn = Number.isFinite(data?.expires_in) && data.expires_in > 0 ? data.expires_in : 600;
    let intervalMs = Number.isFinite(data?.interval) && data.interval > 0 ? data.interval * 1000 : 5_000;
    const deadline = Date.now() + expiresIn * 1000;
    // Safety bound so a mocked clock/sleep can never loop forever.
    const maxAttempts = Math.ceil(expiresIn * 1000 / intervalMs) + 3;

    log('Open this URL in your browser and authorize Vibe Verdict:');
    log(`  ${verifyUri}`);
    log(`Enter this code on the website if asked: ${userCode}`);
    log(`Waiting for authorization (code expires in ${Math.round(expiresIn / 60)} min). Ctrl-C to cancel.`);

    let attempts = 0;
    for (;;) {
      if (stopped || signal?.aborted) return { cancelled: true };
      if (Date.now() >= deadline || attempts >= maxAttempts) {
        throw new Error('Login timed out: the code expired before you authorized it. Run `vibe-agent login` again for a fresh code.');
      }
      attempts += 1;
      await sleep(intervalMs);
      if (stopped || signal?.aborted) return { cancelled: true };
      const poll = await postJson(
        fetchImpl, new URL('/api/auth/device/token', base),
        { device_code: deviceCode, grant_type: 'device_code' }, timeoutMs);
      const errCode = typeof poll.data?.error === 'string' ? poll.data.error : null;
      if (errCode === 'authorization_pending') continue;
      if (errCode === 'slow_down') {
        // The server may send the interval to use (5s); otherwise back off.
        intervalMs = Number.isFinite(poll.data?.interval) && poll.data.interval > 0
          ? poll.data.interval * 1000 : intervalMs + 5_000;
        log('Polling too fast — slowing down.');
        continue;
      }
      if (errCode === 'invalid_grant' || errCode === 'expired_token' || errCode === 'access_denied') {
        throw new Error(
          errCode === 'access_denied'
            ? 'Login denied on the website. Run `vibe-agent login` again if that was a mistake.'
            : 'Login code expired or invalid. Run `vibe-agent login` again for a fresh code.');
      }
      if (errCode) throw new Error(`device login failed: ${errCode.slice(0, 200)}`);
      if (!poll.res.ok) {
        throw new Error(`device login failed (HTTP ${poll.res.status})`);
      }
      const token = poll.data?.agent_token ?? poll.data?.token;
      if (typeof token !== 'string' || token.length < 16) {
        throw new Error('server response did not include an agent token');
      }
      const existing = loadConfig(homeDir) ?? {};
      const config = {
        ...existing,
        server: base.origin,
        token,
        loggedInAt: new Date().toISOString(),
      };
      const path = saveConfig(config, homeDir);
      log(`Logged in to ${base.origin}. Token stored in ${path} (not shown).`);
      return { server: base.origin, configPath: path };
    }
  } finally {
    if (!signal) {
      process.removeListener('SIGINT', onSignal);
      process.removeListener('SIGTERM', onSignal);
    }
  }
}

/**
 * Delete the locally stored login/pairing token. No server call is made:
 * there is no server logout endpoint for agent tokens, so the token stays
 * valid server-side until it expires or is revoked — say so to the user.
 * @returns {{removed:boolean, configPath:string}}
 */
export function logoutAgent({ homeDir, log = console.log } = {}) {
  const path = configPath(homeDir);
  const config = loadConfig(homeDir);
  if (!config?.token) {
    log('Not logged in (no local token found).');
    return { removed: false, configPath: path };
  }
  try { unlinkSync(path); } catch { /* already gone */ }
  log('Logged out: local token deleted.');
  log('Note: no server logout was performed (the website has no agent-token logout endpoint); the old token remains valid server-side until it expires or is revoked. Log in again to get a fresh token.');
  return { removed: true, configPath: path };
}

/**
 * Check the stored token against the server: GET /api/agent/whoami.
 * The live server answers {ok:true, agent:true} for a valid token
 * (401 otherwise) — no user/email is returned by that endpoint.
 * Never prints the token.
 * @returns {0|1|2} exit code: 0 logged in, 1 token rejected/server error, 2 not logged in.
 */
export async function whoami({
  homeDir, fetchImpl = fetch, log = console.log, errorLog = console.error,
  timeoutMs = DEFAULT_LOGIN_TIMEOUT_MS,
} = {}) {
  const config = loadConfig(homeDir);
  if (!config?.token || !config?.server) {
    log('Not logged in. Run `vibe-agent login` to log in from the CLI.');
    return 2;
  }
  let base;
  try { base = validateServerUrl(config.server); } catch {
    errorLog(`Stored server URL is invalid (${config.server}). Log in again.`);
    return 1;
  }
  let res;
  try {
    res = await fetchImpl(new URL('/api/agent/whoami', base), {
      headers: { authorization: `Bearer ${config.token}` },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    errorLog(`could not reach server at ${base.origin}: ${err.cause?.message ?? err.message}`);
    return 1;
  }
  if (res.status === 401) {
    errorLog('Stored token was rejected (401). Log in again with `vibe-agent login`.');
    return 1;
  }
  if (!res.ok) {
    errorLog(`whoami failed (HTTP ${res.status}).`);
    return 1;
  }
  let body = null;
  try { body = await res.json(); } catch { /* empty body still means valid */ }
  log(`${describeWhoami(body)} Server: ${base.origin}.`);
  if (config.pairedAt) log(`Paired: yes (paired ${config.pairedAt}).`);
  else log('Paired: no pairing code used (device login only).');
  return 0;
}
