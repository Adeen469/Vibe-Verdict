import { saveConfig } from './config.mjs';

export function validatePairCode(code) {
  return typeof code === 'string' && /^\d{6}$/.test(code);
}

/** HTTPS required, except loopback for local development. */
export function validateServerUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`invalid --server URL: ${raw}`);
  }
  const loopback = ['localhost', '127.0.0.1', '::1'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new Error('--server must be an https:// URL (http:// is allowed only for localhost)');
  }
  return url;
}

/**
 * Claim a 6-digit pairing code: POST /api/agent/pair/claim.
 * On success the returned long-lived token is stored locally (0600) and
 * never printed or returned to the caller in loggable form.
 */
export async function pairAgent({ code, server, homeDir, fetchImpl = fetch, timeoutMs = 15_000 }) {
  if (!validatePairCode(code)) {
    throw new Error('pairing code must be exactly 6 digits');
  }
  const base = validateServerUrl(server);
  const claimUrl = new URL('/api/agent/pair/claim', base);
  let res;
  try {
    res = await fetchImpl(claimUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code }),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new Error(`could not reach server at ${base.origin}: ${err.cause?.message ?? err.message}`);
  }
  let body = null;
  try { body = await res.json(); } catch { /* non-JSON error body */ }
  if (!res.ok) {
    const detail = typeof body?.error === 'string' ? `: ${body.error.slice(0, 200)}` : '';
    throw new Error(
      res.status === 401 || res.status === 404 || res.status === 410
        ? `pairing code rejected (${res.status})${detail}. Codes are one-time and expire after 10 minutes — generate a new one.`
        : `pairing failed (${res.status})${detail}`,
    );
  }
  const token = body?.token ?? body?.agentToken;
  if (typeof token !== 'string' || token.length < 16) {
    throw new Error('server response did not include an agent token');
  }
  const config = {
    server: base.origin,
    token,
    ...(typeof body.agentId === 'string' ? { agentId: body.agentId } : {}),
    pairedAt: new Date().toISOString(),
  };
  const path = saveConfig(config, homeDir);
  return { server: base.origin, agentId: config.agentId ?? null, configPath: path };
}
