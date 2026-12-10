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
