// Per-isolate token bucket. Design note: on Cloudflare this is a first line
// only — production should add the Workers rate-limiting binding / KV-backed
// counters (plan Phase 5/6 hardening) because isolates are not shared.
const buckets = new Map<string, { tokens: number; updated: number }>();
const CAPACITY = 10;          // burst
const REFILL_PER_MS = 10 / 60_000; // 10 audits / minute / IP

export function allowRequest(ip: string, now = Date.now()): { ok: boolean; retryAfterSec: number } {
  const b = buckets.get(ip) ?? { tokens: CAPACITY, updated: now };
  b.tokens = Math.min(CAPACITY, b.tokens + (now - b.updated) * REFILL_PER_MS);
  b.updated = now;
  if (b.tokens < 1) {
    buckets.set(ip, b);
    return { ok: false, retryAfterSec: Math.ceil((1 - b.tokens) / REFILL_PER_MS / 1000) };
  }
  b.tokens -= 1;
  buckets.set(ip, b);
  if (buckets.size > 10_000) {
    // Evict oldest entries only — clearing all would reset every limit.
    for (const k of buckets.keys()) { buckets.delete(k); if (buckets.size <= 9_000) break; }
  }
  return { ok: true, retryAfterSec: 0 };
}

// --- Optional KV-backed limiter (RATE_LIMIT_KV binding) -------------------
// Fixed 1-minute window counter in KV so the limit is shared across
// isolates. KV is eventually consistent, so this is approximate — good
// enough for abuse control. Any KV error falls back to the in-memory
// bucket above; a missing binding also uses in-memory. Deploy never breaks.
import type { KvLike } from "./bindings";

export const KV_LIMIT_PER_MINUTE = 10;

export async function allowRequestKv(
  kv: KvLike, ip: string, now = Date.now(),
): Promise<{ ok: boolean; retryAfterSec: number }> {
  const windowStart = Math.floor(now / 60_000);
  const key = `rl:${ip}:${windowStart}`;
  const raw = await kv.get(key);
  const count = raw ? Number.parseInt(raw, 10) || 0 : 0;
  if (count >= KV_LIMIT_PER_MINUTE)
    return { ok: false, retryAfterSec: Math.max(1, 60 - Math.floor((now % 60_000) / 1000)) };
  await kv.put(key, String(count + 1), { expirationTtl: 120 });
  return { ok: true, retryAfterSec: 0 };
}

/** Rate-limit gate used by routes: KV when bound, in-memory otherwise. */
export async function checkRateLimit(
  env: { RATE_LIMIT_KV?: KvLike }, ip: string, now = Date.now(),
): Promise<{ ok: boolean; retryAfterSec: number; via: "kv" | "memory" }> {
  if (env.RATE_LIMIT_KV) {
    try {
      return { ...(await allowRequestKv(env.RATE_LIMIT_KV, ip, now)), via: "kv" };
    } catch {
      // KV unavailable — fall through to in-memory, never fail the request.
    }
  }
  return { ...allowRequest(ip, now), via: "memory" };
}
