// Cloudflare Turnstile verification (Phase 6). Active only when
// TURNSTILE_SECRET is set; the site key is exposed to the UI via
// /api/config only when TURNSTILE_SITE_KEY is set. Without the secret the
// audit submit path is unchanged (no fake check).
import type { Env } from "./types";

/** Strip whitespace / surrounding quotes from a pasted .env value
 *  (KEY="value" paste artifact), same guard as OAuth secrets. */
export const cleanTurnstileValue = (v: string | undefined) => {
  let s = v?.trim();
  if (s && s.length >= 2 &&
      ((s.startsWith('"') && s.endsWith('"')) ||
       (s.startsWith("'") && s.endsWith("'"))))
    s = s.slice(1, -1).trim();
  return s || undefined;
};

export const turnstileEnabled = (env: Env) =>
  !!cleanTurnstileValue(env.TURNSTILE_SECRET);

export interface TurnstileResult {
  ok: boolean;
  reason?: string;
  /** Safe Cloudflare error code (e.g. timeout-or-duplicate,
   *  invalid-input-secret). Never contains secret/token. */
  code?: string;
}

export async function verifyTurnstile(
  env: Env, token: string | null | undefined, ip: string,
  fetchImpl: typeof fetch = fetch,
): Promise<TurnstileResult> {
  const secret = cleanTurnstileValue(env.TURNSTILE_SECRET);
  if (!secret) return { ok: true }; // not configured: no check
  if (!token)
    return { ok: false, code: "missing-input-response",
             reason: "Turnstile verification token missing" };
  try {
    const res = await fetchImpl(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          secret, response: token, remoteip: ip,
        }),
        signal: AbortSignal.timeout(10_000),
      });
    const data = (await res.json().catch(() => ({}))) as
      { success?: boolean; "error-codes"?: unknown };
    if (data.success) return { ok: true };
    const codes = (Array.isArray(data["error-codes"])
      ? data["error-codes"] : [])
      .filter((c): c is string =>
        typeof c === "string" && /^[a-z0-9-]+$/.test(c));
    return { ok: false,
             ...(codes.length ? { code: codes[0] } : {}),
             reason: "Turnstile verification failed" +
               (codes.length ? ` (${codes.join(", ")})` : "") };
  } catch {
    return { ok: false, code: "verification-unavailable",
             reason: "Turnstile verification could not be completed" };
  }
}
