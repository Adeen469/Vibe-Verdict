// Optional Sentry error hook (Phase 6): fetch-based envelope, no SDK.
// No-op unless SENTRY_DSN is set. Never throws, never logs the DSN.
import type { Env } from "./types";

export interface SentryTarget { host: string; projectId: string; publicKey: string }
export function parseDsn(dsn: string | undefined): SentryTarget | null {
  if (!dsn) return null;
  try {
    const u = new URL(dsn);
    const projectId = u.pathname.replace(/\//g, "");
    if (!u.username || !projectId) return null;
    return { host: u.host, projectId, publicKey: u.username };
  } catch { return null; }
}

export async function captureError(
  env: Env, err: unknown, context: string,
  fetchImpl: typeof fetch = fetch,
): Promise<boolean> {
  const target = parseDsn(env.SENTRY_DSN);
  if (!target) return false;
  try {
    const eventId = crypto.randomUUID().replace(/-/g, "");
    const envelope = [
      JSON.stringify({ event_id: eventId, sent_at: new Date().toISOString() }),
      JSON.stringify({ type: "event" }),
      JSON.stringify({
        event_id: eventId, timestamp: Date.now() / 1000, platform: "javascript",
        level: "error",
        exception: { values: [{
          type: err instanceof Error ? err.name : "Error",
          value: (err instanceof Error ? err.message : String(err)).slice(0, 500),
        }] },
        tags: { context },
      }),
    ].join("\n");
    const res = await fetchImpl(
      `https://${target.host}/api/${target.projectId}/envelope/`, {
        method: "POST",
        headers: {
          "content-type": "application/x-sentry-envelope",
          "x-sentry-auth": `Sentry sentry_version=7, sentry_key=${target.publicKey}`,
        },
        body: envelope, signal: AbortSignal.timeout(5_000),
      });
    return res.ok;
  } catch { return false; }
}
