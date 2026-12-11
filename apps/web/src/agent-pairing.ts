// Agent pairing: dashboard shows a 6-digit code valid 10 minutes; agent CLI
// claims it once and receives a long-lived token. Only hashes are stored
// (pairing_codes / agent_tokens from migration 0001; user_id binding added
// by migration 0002 when present). Phase 5: D1-backed when the DB binding
// exists, in-memory fallback otherwise (local dev/tests). Codes/tokens are
// never logged.
import { randomHex, sha256Hex } from "./crypto-util";
import type { D1Like } from "./store";
import type { Env } from "./types";

const codes = new Map<string, { expires: number; claimed: boolean; userId: string | null }>();
const tokenHashes = new Map<string, string | null>();
const CODE_TTL_MS = 10 * 60_000;
const codeHash = (code: string) => sha256Hex(`vv-pair:${code}`);
const newCode = () =>
  String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, "0");

// --- in-memory (fallback / unit tests) -------------------------------------
export function issuePairingCode(now = Date.now(), userId: string | null = null): { code: string; expiresAt: string } {
  for (const [k, v] of codes) if (v.expires < now) codes.delete(k);
  let code = "";
  do { code = newCode(); } while (codes.has(code));
  const expires = now + CODE_TTL_MS;
  codes.set(code, { expires, claimed: false, userId });
  return { code, expiresAt: new Date(expires).toISOString() };
}

export async function claimPairingCode(code: string, now = Date.now()): Promise<string> {
  if (!/^\d{6}$/.test(code)) throw new Error("Invalid pairing code");
  const entry = codes.get(code);
  if (!entry || entry.claimed || entry.expires < now)
    throw new Error("Invalid or expired pairing code");
  entry.claimed = true;
  codes.delete(code);
  const token = randomHex(32);
  tokenHashes.set(await sha256Hex(token), entry.userId);
  return token;
}

export async function verifyAgentToken(token: string | null): Promise<boolean> {
  return (await agentTokenOwnerMemory(token)) !== undefined;
}

/** Issue a long-lived agent token for a user (same token the pairing claim
 *  issues, so it works with /api/agent/jobs/claim and /api/agent/whoami).
 *  Used by the device flow after the user authorizes in a browser. The
 *  token value is returned exactly once to the caller and never logged. */
export async function issueAgentTokenFor(
  env: Env, userId: string | null, now = Date.now(),
): Promise<string> {
  const token = randomHex(32);
  if (!env.DB) {
    tokenHashes.set(await sha256Hex(token), userId);
    return token;
  }
  await insertWithOptionalUser(env.DB, "agent_tokens",
    "token_hash,created_at,revoked",
    [await sha256Hex(token), new Date(now).toISOString(), 0], userId);
  return token;
}
async function agentTokenOwnerMemory(
  token: string | null): Promise<string | null | undefined> {
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return undefined;
  const hash = await sha256Hex(token);
  return tokenHashes.has(hash) ? tokenHashes.get(hash)! : undefined;
}

// --- D1-backed (production) -------------------------------------------------
async function insertWithOptionalUser(
  db: D1Like, table: string, cols: string, values: unknown[], userId: string | null,
): Promise<void> {
  if (userId) {
    try {
      await db.prepare(`INSERT INTO ${table} (${cols},user_id) VALUES (${values.map(() => "?").join(",")},?)`)
        .bind(...values, userId).run();
      return;
    } catch (e) {
      if (!/no column|has no column/i.test(e instanceof Error ? e.message : ""))
        throw e;
    }
  }
  await db.prepare(`INSERT INTO ${table} (${cols}) VALUES (${values.map(() => "?").join(",")})`)
    .bind(...values).run();
}

export async function issuePairingCodeFor(
  env: Env, userId: string | null = null, now = Date.now(),
): Promise<{ code: string; expiresAt: string; storage: "d1" | "memory" }> {
  if (!env.DB) return { ...issuePairingCode(now, userId), storage: "memory" };
  const expiresAt = new Date(now + CODE_TTL_MS).toISOString();
  await env.DB.prepare("DELETE FROM pairing_codes WHERE expires_at < ?")
    .bind(new Date(now).toISOString()).run().catch(() => {});
  for (let attempt = 0; attempt < 5; attempt++) {
    const code = newCode();
    try {
      await insertWithOptionalUser(env.DB, "pairing_codes",
        "code_hash,expires_at,claimed", [await codeHash(code), expiresAt, 0], userId);
      return { code, expiresAt, storage: "d1" };
    } catch (e) {
      if (!/unique|constraint/i.test(e instanceof Error ? e.message : "")) throw e;
    }
  }
  throw new Error("Could not issue pairing code");
}

export async function claimPairingCodeFor(
  env: Env, code: string, now = Date.now(),
): Promise<string> {
  if (!/^\d{6}$/.test(code)) throw new Error("Invalid pairing code");
  if (!env.DB) return claimPairingCode(code, now);
  const hash = await codeHash(code);
  const res = await env.DB.prepare(
    "UPDATE pairing_codes SET claimed=1 WHERE code_hash=? AND claimed=0 AND expires_at>?",
  ).bind(hash, new Date(now).toISOString()).run() as
    { meta?: { changes?: number } };
  if (!res?.meta?.changes) throw new Error("Invalid or expired pairing code");
  let userId: string | null = null;
  try {
    const row = await env.DB.prepare(
      "SELECT user_id FROM pairing_codes WHERE code_hash=?",
    ).bind(hash).first<{ user_id: string | null }>();
    userId = row?.user_id ?? null;
  } catch { /* pre-0002 schema: no user binding */ }
  await env.DB.prepare("DELETE FROM pairing_codes WHERE code_hash=?")
    .bind(hash).run().catch(() => {});
  const token = randomHex(32);
  await insertWithOptionalUser(env.DB, "agent_tokens",
    "token_hash,created_at,revoked",
    [await sha256Hex(token), new Date(now).toISOString(), 0], userId);
  return token;
}

export async function verifyAgentTokenFor(env: Env, token: string | null): Promise<boolean> {
  return (await agentTokenOwnerFor(env, token)) !== undefined;
}
/** Revoke an agent token (logout): it stops working for whoami, job claim,
 *  and GitHub-token fetch. Returns true when a live token was revoked,
 *  false when the token was already invalid/revoked. */
export async function revokeAgentTokenFor(env: Env, token: string | null): Promise<boolean> {
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return false;
  const hash = await sha256Hex(token);
  if (!env.DB) return tokenHashes.delete(hash);
  try {
    const res = await env.DB.prepare(
      "UPDATE agent_tokens SET revoked=1 WHERE token_hash=? AND revoked=0",
    ).bind(hash).run() as { meta?: { changes?: number } };
    return (res?.meta?.changes ?? 0) > 0;
  } catch { return false; }
}
/** Owner user id for an agent token; null = unbound/legacy token,
 *  undefined = invalid/revoked. Agent may only claim its owner's jobs
 *  (plus legacy unowned jobs). */
export async function agentTokenOwnerFor(
  env: Env, token: string | null,
): Promise<string | null | undefined> {
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return undefined;
  if (!env.DB) return agentTokenOwnerMemory(token);
  try {
    const row = await env.DB.prepare(
      "SELECT token_hash, user_id FROM agent_tokens WHERE token_hash=? AND revoked=0",
    ).bind(await sha256Hex(token)).first<{ user_id: string | null }>();
    return row ? row.user_id ?? null : undefined;
  } catch {
    try { // pre-0002 schema: no user_id column
      const row = await env.DB.prepare(
        "SELECT token_hash FROM agent_tokens WHERE token_hash=? AND revoked=0",
      ).bind(await sha256Hex(token)).first();
      return row ? null : undefined;
    } catch { return undefined; }
  }
}
