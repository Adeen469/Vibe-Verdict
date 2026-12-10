import { auditRepo } from "./repo-audit";
import { auditUrl } from "./url-audit";
import { allowRequest } from "./rate-limit";
import { claimPairingCode, issuePairingCode, verifyAgentToken } from "./agent-pairing";
import type { Env } from "./types";

const SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "cross-origin-opener-policy": "same-origin",
};

function withHeaders(res: Response): Response {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) h.set(k, v);
  return new Response(res.body, { status: res.status, headers: h });
}
const json = (body: unknown, status = 200, extra: Record<string, string> = {}) =>
  withHeaders(new Response(JSON.stringify(body), {
    status, headers: { "content-type": "application/json", "cache-control": "no-store", ...extra },
  }));

/** Strict validation: exact keys, typed, length-capped. */
export function parseAuditRequest(body: unknown): { kind: "url" | "repo"; target: string } {
  if (typeof body !== "object" || body === null || Array.isArray(body))
    throw new Error("Body must be a JSON object");
  const keys = Object.keys(body);
  if (keys.length !== 2 || !keys.includes("kind") || !keys.includes("target"))
    throw new Error("Only {kind, target} are allowed");
  const { kind, target } = body as Record<string, unknown>;
  if (kind !== "url" && kind !== "repo") throw new Error('kind must be "url" or "repo"');
  if (typeof target !== "string" || !target.trim() || target.length > 2048)
    throw new Error("target must be a non-empty string up to 2048 chars");
  return { kind, target: target.trim() };
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/api/health")
      return json({ ok: true, phase: 1, service: "vibe-verdict" });

    if (url.pathname === "/api/audit") {
      if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
      if (!/^application\/json\s*(;|$)/i.test(req.headers.get("content-type") ?? ""))
        return json({ error: "Content-Type must be application/json" }, 415);
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      const gate = allowRequest(ip);
      if (!gate.ok)
        return json({ error: "Rate limit exceeded" }, 429, { "retry-after": String(gate.retryAfterSec) });
      let parsed: { kind: "url" | "repo"; target: string };
      try {
        const buf = await req.arrayBuffer();
        if (buf.byteLength > 4096) throw new Error("Request body too large");
        const text = new TextDecoder().decode(buf);
        parsed = parseAuditRequest(JSON.parse(text));
      } catch (e) {
        return json({ error: e instanceof Error ? e.message : "Invalid request" }, 400);
      }
      try {
        const report = parsed.kind === "url"
          ? await auditUrl(parsed.target)
          : await auditRepo(parsed.target, env);
        return json(report);
      } catch (e) {
        const msg = e instanceof Error ? e.message : "Audit failed";
        const clientError = /^(Invalid URL|Only |URLs with|That host|Private\/|Numeric|A public|Enter a|Repo not found|Too many)/.test(msg);
        return json({ error: clientError ? msg : "Audit could not be completed" }, clientError ? 400 : 502);
      }
    }
    if (url.pathname === "/api/agent/pair/code" && req.method === "POST") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!allowRequest(ip).ok) return json({ error: "Rate limit exceeded" }, 429);
      return json(issuePairingCode());
    }
    if (url.pathname === "/api/agent/pair/claim" && req.method === "POST") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!allowRequest(ip).ok) return json({ error: "Rate limit exceeded" }, 429);
      try {
        const buf = await req.arrayBuffer();
        if (buf.byteLength > 1024) throw new Error("Invalid pairing code");
        const body = JSON.parse(new TextDecoder().decode(buf)) as { code?: unknown };
        if (typeof body.code !== "string") throw new Error("Invalid pairing code");
        return json({ token: await claimPairingCode(body.code) });
      } catch { return json({ error: "Invalid or expired pairing code" }, 400); }
    }
    if (url.pathname === "/api/agent/whoami") {
      const auth = req.headers.get("authorization") ?? "";
      const ok = await verifyAgentToken(auth.startsWith("Bearer ") ? auth.slice(7) : null);
      return ok ? json({ ok: true, agent: true }) : json({ error: "Unauthorized" }, 401);
    }
    if (url.pathname.startsWith("/api/")) return json({ error: "Not found" }, 404);
    if (!env.ASSETS) return json({ error: "Assets binding missing" }, 500);
    return withHeaders(await env.ASSETS.fetch(req));
  },
};
