// Cloudflare Turnstile verification (Phase 6). Active only when
// TURNSTILE_SECRET is set; the site key is exposed to the UI via
// /api/config only when TURNSTILE_SITE_KEY is set. Without the secret the
// audit submit path is unchanged (no fake check).
import type { Env } from "./types";

export const turnstileEnabled = (env: Env) => !!env.TURNSTILE_SECRET;

export async function verifyTurnstile(
  env: Env, token: string | null | undefined, ip: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{ ok: boolean; reason?: string }> {
  if (!env.TURNSTILE_SECRET) return { ok: true }; // not configured: no check
  if (!token) return { ok: false, reason: "Turnstile verification token missing" };
  try {
    const res = await fetchImpl(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          secret: env.TURNSTILE_SECRET, response: token, remoteip: ip,
        }),
        signal: AbortSignal.timeout(10_000),
      });
    const data = (await res.json().catch(() => ({}))) as { success?: boolean };
    return data.success
      ? { ok: true }
      : { ok: false, reason: "Turnstile verification failed" };
  } catch {
    return { ok: false, reason: "Turnstile verification could not be completed" };
  }
}
