// Device authorization flow (RFC 8628-style) for CLI login — the pivot's
// auth path: the CLI asks for a code, the user authorizes it in a browser,
// the CLI polls for an agent token. No password or OAuth secret ever
// touches the CLI, and the user authorizes from a browser they trust.
//
//   CLI: POST /api/auth/device/code
//        -> { device_code, user_code, verification_uri,
//             verification_uri_complete, expires_in, interval }
//   User: opens verification_uri(_complete), logs in, enters user_code
//         -> POST /api/auth/device/authorize { user_code }
//   CLI: POST /api/auth/device/token { device_code, grant_type }
//        -> { error: "authorization_pending" } while waiting,
//           { error: "slow_down" } when polling too fast,
//           { agent_token } once authorized.
//
// Security: ONLY SHA-256 hashes are stored (device code, user code, IP);
// the device code is returned exactly once, at issuance, and is never
// logged or returned again. Codes are single-use with a 10-minute expiry:
// authorizing consumes the pending code and stores an authorization record
// keyed by device-code hash; exchanging the token deletes that record.
// D1 (migration 0005_device_auth.sql) when the DB binding exists, in-memory
// fallback otherwise (local dev/tests) — a missing migration never crashes,
// it falls back to memory like pairing codes do.
import { randomHex, sha256Hex } from "./crypto-util";
import { issueAgentTokenFor } from "./agent-pairing";
import type { D1Like } from "./store";
import type { Env } from "./types";

export const DEVICE_CODE_TTL_MS = 10 * 60_000;
export const DEVICE_POLL_INTERVAL_SEC = 5;
export const MAX_PENDING_CODES_PER_IP = 5;
/** Polls allowed per code: 10 minutes at the 5s interval, plus slack. */
export const MAX_DEVICE_POLLS = 150;

const deviceHash = (code: string) => sha256Hex(`vv-device:${code}`);
const userHash = (code: string) => sha256Hex(`vv-device-user:${code}`);
const ipHash = (ip: string) => sha256Hex(`vv-device-ip:${ip}`);

// User code: 8 chars from an unambiguous alphabet (no 0/O/1/I/L),
// shown as XXXX-XXXX so it is easy to type.
const USER_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
function newUserCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  const chars = [...bytes].map((b) => USER_ALPHABET[b % USER_ALPHABET.length]);
  return `${chars.slice(0, 4).join("")}-${chars.slice(4).join("")}`;
}
/** Normalize a typed user code: uppercase, ignore dashes/spaces. */
export function normalizeUserCode(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const clean = raw.toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (clean.length !== 8 || ![...clean].every((c) => USER_ALPHABET.includes(c)))
    return null;
  return `${clean.slice(0, 4)}-${clean.slice(4)}`;
}

export interface DeviceCodeIssued {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}

interface Pending {
  deviceHash: string;
  userHash: string;
  ipHash: string;
  expires: number;
  lastPolledAt: number | null;
  polls: number;
}
interface Authorization { userId: string; expires: number; }

// --- in-memory (fallback / unit tests) -------------------------------------
const pendingByDevice = new Map<string, Pending>();
const pendingByUser = new Map<string, string>(); // userHash -> deviceHash
const authorizations = new Map<string, Authorization>();
function purgeMemory(now: number) {
  for (const [k, v] of pendingByDevice)
    if (v.expires < now) { pendingByDevice.delete(k); pendingByUser.delete(v.userHash); }
  for (const [k, v] of authorizations) if (v.expires < now) authorizations.delete(k);
}
function memoryPendingForIp(hash: string, now: number): number {
  purgeMemory(now);
  let n = 0;
  for (const v of pendingByDevice.values()) if (v.ipHash === hash) n++;
  return n;
}
const isMissingTable = (e: unknown) =>
  /no such table/i.test(e instanceof Error ? e.message : String(e));

// --- D1-backed (production) -------------------------------------------------
async function d1PendingForIp(db: D1Like, hash: string, now: number): Promise<number> {
  const row = await db.prepare(
    "SELECT COUNT(*) AS n FROM device_codes WHERE ip_hash=? AND expires_at>?",
  ).bind(hash, new Date(now).toISOString()).first<{ n: number }>();
  return Number(row?.n ?? 0);
}
async function d1Issue(db: D1Like, p: Pending, now: number): Promise<void> {
  await db.prepare("DELETE FROM device_codes WHERE expires_at<?")
    .bind(new Date(now).toISOString()).run().catch(() => {});
  await db.prepare(
    `INSERT INTO device_codes
       (device_code_hash,user_code_hash,ip_hash,user_id,authorized,expires_at,last_polled_at,polls,created_at)
     VALUES (?,?,?,NULL,0,?,NULL,0,?)`,
  ).bind(p.deviceHash, p.userHash, p.ipHash,
    new Date(p.expires).toISOString(), new Date(now).toISOString()).run();
}

export class TooManyDeviceCodes extends Error {}

/** Issue a device code. Throws TooManyDeviceCodes when this IP already has
 *  MAX_PENDING_CODES_PER_IP pending codes. */
export async function issueDeviceCodeFor(
  env: Env, origin: string, ip: string, now = Date.now(),
): Promise<DeviceCodeIssued> {
  const ipH = await ipHash(ip);
  let pending = 0;
  if (env.DB) {
    try { pending = await d1PendingForIp(env.DB, ipH, now); }
    catch (e) { if (!isMissingTable(e)) throw e; }
  }
  if (!env.DB || pending === 0) {
    // D1 missing-table fallback counts memory; D1 path counts D1.
    // (When D1 worked, pending above is authoritative.)
    if (!env.DB) pending = memoryPendingForIp(ipH, now);
  }
  if (pending >= MAX_PENDING_CODES_PER_IP)
    throw new TooManyDeviceCodes(
      "Too many pending login codes from this address — finish or wait for one to expire.");
  const deviceCode = randomHex(32);
  const userCode = newUserCode();
  const p: Pending = {
    deviceHash: await deviceHash(deviceCode),
    userHash: await userHash(userCode),
    ipHash: ipH, expires: now + DEVICE_CODE_TTL_MS, lastPolledAt: null, polls: 0,
  };
  if (env.DB) {
    try { await d1Issue(env.DB, p, now); }
    catch (e) {
      if (!isMissingTable(e)) throw e;
      pendingByDevice.set(p.deviceHash, p);
      pendingByUser.set(p.userHash, p.deviceHash);
    }
  } else {
    pendingByDevice.set(p.deviceHash, p);
    pendingByUser.set(p.userHash, p.deviceHash);
  }
  const verification_uri = `${origin}/authorize/device`;
  return {
    device_code: deviceCode, user_code: userCode, verification_uri,
    verification_uri_complete: `${verification_uri}?user_code=${userCode}`,
    expires_in: DEVICE_CODE_TTL_MS / 1000, interval: DEVICE_POLL_INTERVAL_SEC,
  };
}

/** Authorize a pending code for a logged-in user. Consumes the pending code
 *  (single-use) and stores an authorization record keyed by device-code
 *  hash. Returns false for an unknown/expired/already-used code. */
export async function authorizeDeviceCodeFor(
  env: Env, userCodeRaw: unknown, userId: string, now = Date.now(),
): Promise<boolean> {
  const userCode = normalizeUserCode(userCodeRaw);
  if (!userCode) return false;
  const uHash = await userHash(userCode);
  if (env.DB) {
    try {
      const row = await env.DB.prepare(
        `SELECT device_code_hash, expires_at FROM device_codes
         WHERE user_code_hash=? AND authorized=0 AND expires_at>?`,
      ).bind(uHash, new Date(now).toISOString())
        .first<{ device_code_hash: string; expires_at: string }>();
      if (!row) return false;
      const dHash = String(row.device_code_hash);
      await env.DB.prepare("DELETE FROM device_codes WHERE device_code_hash=?")
        .bind(dHash).run();
      await env.DB.prepare(
        `INSERT INTO device_authorizations
           (device_code_hash,user_id,authorized_at,expires_at) VALUES (?,?,?,?)`,
      ).bind(dHash, userId, new Date(now).toISOString(), String(row.expires_at)).run();
      return true;
    } catch (e) {
      if (!isMissingTable(e)) throw e;
      // fall through to memory
    }
  }
  purgeMemory(now);
  const dHash = pendingByUser.get(uHash);
  if (!dHash) return false;
  const p = pendingByDevice.get(dHash);
  if (!p || p.expires < now) return false;
  pendingByDevice.delete(dHash);
  pendingByUser.delete(uHash);
  authorizations.set(dHash, { userId, expires: p.expires });
  return true;
}

export type DevicePoll =
  | { status: "pending" }
  | { status: "slow_down" }
  | { status: "authorized"; userId: string }
  | { status: "invalid" };

/** CLI poll step. "authorized" is returned once; the authorization record
 *  is deleted at that point, so a second exchange is "invalid". */
export async function pollDeviceTokenFor(
  env: Env, deviceCodeRaw: unknown, now = Date.now(),
): Promise<DevicePoll> {
  if (typeof deviceCodeRaw !== "string" || !/^[0-9a-f]{64}$/.test(deviceCodeRaw))
    return { status: "invalid" };
  const dHash = await deviceHash(deviceCodeRaw);
  if (env.DB) {
    try {
      const auth = await env.DB.prepare(
        "SELECT user_id, expires_at FROM device_authorizations WHERE device_code_hash=?",
      ).bind(dHash).first<{ user_id: string; expires_at: string }>();
      if (auth) {
        if (Date.parse(String(auth.expires_at)) < now) {
          await env.DB.prepare("DELETE FROM device_authorizations WHERE device_code_hash=?")
            .bind(dHash).run().catch(() => {});
          return { status: "invalid" };
        }
        await env.DB.prepare("DELETE FROM device_authorizations WHERE device_code_hash=?")
          .bind(dHash).run();
        return { status: "authorized", userId: String(auth.user_id) };
      }
      const row = await env.DB.prepare(
        "SELECT expires_at, last_polled_at, polls FROM device_codes WHERE device_code_hash=?",
      ).bind(dHash).first<{ expires_at: string; last_polled_at: string | null; polls: number }>();
      if (!row) return { status: "invalid" };
      if (Date.parse(String(row.expires_at)) < now) {
        await env.DB.prepare("DELETE FROM device_codes WHERE device_code_hash=?")
          .bind(dHash).run().catch(() => {});
        return { status: "invalid" };
      }
      const last = row.last_polled_at ? Date.parse(String(row.last_polled_at)) : null;
      if (last !== null && now - last < DEVICE_POLL_INTERVAL_SEC * 1000)
        return { status: "slow_down" };
      const polls = Number(row.polls ?? 0) + 1;
      if (polls > MAX_DEVICE_POLLS) {
        await env.DB.prepare("DELETE FROM device_codes WHERE device_code_hash=?")
          .bind(dHash).run().catch(() => {});
        return { status: "invalid" };
      }
      await env.DB.prepare(
        "UPDATE device_codes SET last_polled_at=?, polls=? WHERE device_code_hash=?",
      ).bind(new Date(now).toISOString(), polls, dHash).run();
      return { status: "pending" };
    } catch (e) {
      if (!isMissingTable(e)) throw e;
      // fall through to memory
    }
  }
  purgeMemory(now);
  const auth = authorizations.get(dHash);
  if (auth) {
    if (auth.expires < now) { authorizations.delete(dHash); return { status: "invalid" }; }
    authorizations.delete(dHash);
    return { status: "authorized", userId: auth.userId };
  }
  const p = pendingByDevice.get(dHash);
  if (!p || p.expires < now) return { status: "invalid" };
  if (p.lastPolledAt !== null && now - p.lastPolledAt < DEVICE_POLL_INTERVAL_SEC * 1000)
    return { status: "slow_down" };
  p.polls += 1;
  if (p.polls > MAX_DEVICE_POLLS) {
    pendingByDevice.delete(dHash);
    pendingByUser.delete(p.userHash);
    return { status: "invalid" };
  }
  p.lastPolledAt = now;
  return { status: "pending" };
}

/** Exchange an authorized device code for a long-lived agent token (same
 *  token issuance as pairing, so it works with /api/agent/jobs/claim and
 *  /api/agent/whoami). Call only after pollDeviceTokenFor returned
 *  "authorized". */
export async function issueAgentTokenForDevice(
  env: Env, userId: string, now = Date.now(),
): Promise<string> {
  return issueAgentTokenFor(env, userId, now);
}

// --- token-poll abuse limit (per IP, in-memory first line) -----------------
// The shared 10/min limiter would break legitimate polling (every 5s), so
// token polling has its own bucket: 30 polls/min/IP, plus per-code
// slow_down above. Eventually consistent across isolates is fine here:
// the device code itself is unguessable (256-bit) and single-use.
const tokenPollBuckets = new Map<string, { tokens: number; updated: number }>();
export function allowDeviceTokenPoll(ip: string, now = Date.now()): boolean {
  const b = tokenPollBuckets.get(ip) ?? { tokens: 30, updated: now };
  b.tokens = Math.min(30, b.tokens + (now - b.updated) * (30 / 60_000));
  b.updated = now;
  if (b.tokens < 1) { tokenPollBuckets.set(ip, b); return false; }
  b.tokens -= 1;
  tokenPollBuckets.set(ip, b);
  if (tokenPollBuckets.size > 10_000) {
    for (const k of tokenPollBuckets.keys()) {
      tokenPollBuckets.delete(k);
      if (tokenPollBuckets.size <= 9_000) break;
    }
  }
  return true;
}

/** The /authorize/device page (CSP-safe: logic lives in /device-authorize.js). */
export function deviceAuthorizePage(): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize device — Vibe Verdict</title>
<meta name="description" content="Authorize your Vibe Verdict CLI agent to act as your account.">
<link rel="canonical" href="https://vibe-verdict.qaengineer.workers.dev/authorize/device">
<link rel="icon" href="/favicon.svg"><link rel="stylesheet" href="/styles.css?v=10">
<script src="/theme.js?v=4"></script></head><body>
<header class="navbar"><a class="brand" href="/" aria-label="Vibe Verdict home"><svg class="logo" viewBox="420 530 720 600" width="52" height="43" aria-hidden="true" focusable="false"><use href="/logo.svg?v=4#mark"/></svg></a>
<button class="nav-toggle" type="button" aria-expanded="false" aria-controls="primary-nav" aria-label="Open menu"><span></span><span></span><span></span></button>
<nav id="primary-nav" class="primary-nav" aria-label="Primary"><a class="nav-link" href="/">Home</a>
<span id="auth-area" class="auth-area"></span><button id="theme-toggle" type="button" aria-label="Toggle dark theme">Theme</button></nav></header>
<main>
<h1>Authorize this device</h1>
<p class="muted">Your CLI agent asked to log in as your Vibe Verdict account.
Enter the 8-character code it showed you. The code expires after 10 minutes
and works once. Only authorize a device you own — it will be able to run
audits and clone repos your account can access.</p>
<section class="card" id="device-login-card" aria-label="Log in first" hidden>
<h2>Log in first</h2>
<p class="muted">Log in with the account the agent should use, then come back
here — your code is kept in the link.</p>
<p><a class="download-btn" id="device-google-login" href="/api/auth/google">Log in with Google</a>
<a class="download-btn" id="device-github-login" href="/api/auth/github">Log in with GitHub</a></p>
<p class="muted">Email + password? <a id="device-email-login" href="/">Log in on the home page</a>,
then open this authorize link again.</p></section>
<section class="card" id="device-authorize-card" aria-label="Enter device code" hidden>
<form id="device-authorize-form">
<label class="muted" for="device-user-code">Device code (XXXX-XXXX)</label>
<input type="text" id="device-user-code" required maxlength="9" autocomplete="off" placeholder="XXXX-XXXX">
<button class="primary" type="submit" id="device-authorize-btn">Authorize this device</button></form>
<p class="muted" id="device-authorize-status" role="status"></p></section>
</main><footer><p>Vibe Verdict. Only authorize devices you own.</p>
<p><a href="/privacy.html">Privacy</a> · <a href="/terms.html">Terms</a> · <button type="button" class="cookie-settings" data-cookie-settings>Cookie settings</button></p></footer>
<script src="/device-authorize.js?v=1"></script><script src="/cookies.js?v=2"></script></body></html>`;
}
