import { auditRepo } from "./repo-audit";
import { auditUrl } from "./url-audit";
import { checkRateLimit } from "./rate-limit";
import { enqueueAuditJob, handleQueueBatch } from "./audit-queue";
import { deleteArtifact, getArtifact, putArtifact } from "./artifacts";
import type { QueueBatchLike } from "./bindings";
import { claimPairingCode, issuePairingCode, verifyAgentToken } from "./agent-pairing";
import type { Env } from "./types";
import { RETENTION_MS, getStore, newId } from "./store";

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
      return json({ ok: true, phase: 1, service: "vibe-verdict",
        bindings: { db: !!env.DB, kv: !!env.RATE_LIMIT_KV,
          queue: !!env.AUDIT_QUEUE, r2: !!env.REPORTS_BUCKET } });

    if (url.pathname === "/api/audit") {
      if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
      if (!/^application\/json\s*(;|$)/i.test(req.headers.get("content-type") ?? ""))
        return json({ error: "Content-Type must be application/json" }, 415);
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      const gate = await checkRateLimit(env, ip);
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
        const now = new Date();
        const historyId = newId();
        await getStore(env).saveHistory({
          id: historyId, kind: parsed.kind, target: parsed.target,
          score: report.score, verdict: report.verdict, report,
          createdAt: now.toISOString(),
          expiresAt: new Date(now.getTime() + RETENTION_MS).toISOString(),
        }).catch(() => {}); // history failure must not fail the audit
        return json({ ...report, historyId });
      } catch (e) {
        const msg = e instanceof Error ? e.message : "Audit failed";
        const clientError = /^(Invalid URL|Only |URLs with|That host|Private\/|Numeric|A public|Enter a|Repo not found|Too many)/.test(msg);
        return json({ error: clientError ? msg : "Audit could not be completed" }, clientError ? 400 : 502);
      }
    }
    if (url.pathname === "/api/agent/pair/code" && req.method === "POST") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!(await checkRateLimit(env, ip)).ok) return json({ error: "Rate limit exceeded" }, 429);
      return json(issuePairingCode());
    }
    if (url.pathname === "/api/agent/pair/claim" && req.method === "POST") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!(await checkRateLimit(env, ip)).ok) return json({ error: "Rate limit exceeded" }, 429);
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

    const store = getStore(env);
    const agentAuthed = async () => {
      const auth = req.headers.get("authorization") ?? "";
      return verifyAgentToken(auth.startsWith("Bearer ") ? auth.slice(7) : null);
    };
    const readJson = async (max: number) => {
      const buf = await req.arrayBuffer();
      if (buf.byteLength > max) throw new Error("Request body too large");
      return JSON.parse(new TextDecoder().decode(buf)) as Record<string, unknown>;
    };
    if (url.pathname === "/api/jobs" && req.method === "POST") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!(await checkRateLimit(env, ip)).ok) return json({ error: "Rate limit exceeded" }, 429);
      try {
        const parsed = parseAuditRequest(await readJson(4096));
        const job = { id: newId(), kind: parsed.kind, target: parsed.target,
          status: "queued" as const, result: null, createdAt: new Date().toISOString(),
          claimedAt: null, finishedAt: null };
        await store.createJob(job);
        const dispatch = await enqueueAuditJob(env, job);
        return json({ id: job.id, status: job.status, dispatch }, 202);
      } catch (e) { return json({ error: e instanceof Error ? e.message : "Invalid request" }, 400); }
    }
    if (url.pathname === "/api/agent/jobs/claim" && req.method === "POST") {
      if (!(await agentAuthed())) return json({ error: "Unauthorized" }, 401);
      const job = await store.claimJob(new Date().toISOString());
      return job ? json({ job: { id: job.id, kind: job.kind, target: job.target } })
                 : json({ job: null });
    }
    const resultMatch = url.pathname.match(/^\/api\/agent\/jobs\/([0-9a-f-]{36})\/result$/);
    if (resultMatch && req.method === "POST") {
      if (!(await agentAuthed())) return json({ error: "Unauthorized" }, 401);
      try {
        const body = await readJson(262_144);
        if (typeof body.ok !== "boolean" || !("result" in body))
          return json({ error: "Body must be {ok: boolean, result}" }, 400);
        const done = await store.finishJob(resultMatch[1], body.ok, body.result, new Date().toISOString());
        return done ? json({ ok: true }) : json({ error: "Job not in claimed state" }, 409);
      } catch (e) { return json({ error: e instanceof Error ? e.message : "Invalid request" }, 400); }
    }
    const jobMatch = url.pathname.match(/^\/api\/jobs\/([0-9a-f-]{36})$/);
    if (jobMatch && req.method === "GET") {
      const job = await store.getJob(jobMatch[1]);
      return job ? json(job) : json({ error: "Not found" }, 404);
    }
    const artifactMatch = url.pathname.match(
      /^\/api\/artifacts\/([0-9a-f-]{36})\/(screenshot\.png|screenshot\.jpg|report\.pdf)$/);
    if (artifactMatch && req.method === "PUT") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!(await checkRateLimit(env, ip)).ok)
        return json({ error: "Rate limit exceeded" }, 429);
      const body = await req.arrayBuffer();
      const r = await putArtifact(env.REPORTS_BUCKET, artifactMatch[1], artifactMatch[2],
        body, req.headers.get("content-type") ?? "");
      return r.ok ? json({ ok: true, key: r.key })
        : json({ error: r.error, ...(r.reason ? { reason: r.reason } : {}) }, r.status);
    }
    if (artifactMatch && req.method === "GET") {
      const r = await getArtifact(env.REPORTS_BUCKET, artifactMatch[1], artifactMatch[2]);
      if (!r.ok)
        return json({ error: r.error, ...(r.reason ? { reason: r.reason } : {}) }, r.status);
      return withHeaders(new Response(r.body, { headers: {
        "content-type": r.contentType, "cache-control": "private, no-store",
        "content-disposition": artifactMatch[2].endsWith(".pdf")
          ? `attachment; filename="${artifactMatch[2]}"` : "inline",
      } }));
    }
    if (artifactMatch && req.method === "DELETE") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!(await checkRateLimit(env, ip)).ok)
        return json({ error: "Rate limit exceeded" }, 429);
      const r = await deleteArtifact(env.REPORTS_BUCKET, artifactMatch[1], artifactMatch[2]);
      return r.ok ? json({ ok: true })
        : json({ error: r.error, ...(r.reason ? { reason: r.reason } : {}) }, r.status);
    }
    if (url.pathname === "/api/history" && req.method === "GET")
      return json({ items: await store.listHistory(50) });
    const histMatch = url.pathname.match(/^\/api\/history\/([0-9a-f-]{36})$/);
    if (histMatch && req.method === "GET") {
      const entry = await store.getHistory(histMatch[1]);
      return entry ? json(entry) : json({ error: "Not found" }, 404);
    }
    if (histMatch && req.method === "DELETE") {
      return (await store.deleteHistory(histMatch[1]))
        ? json({ ok: true }) : json({ error: "Not found" }, 404);
    }
    if (url.pathname.startsWith("/api/")) return json({ error: "Not found" }, 404);
    if (!env.ASSETS) return json({ error: "Assets binding missing" }, 500);
    return withHeaders(await env.ASSETS.fetch(req));
  },
  /** Cloudflare Queues consumer (AUDIT_QUEUE). Only fires when the queue
   *  binding + consumer are configured in wrangler.toml; harmless otherwise. */
  async queue(batch: QueueBatchLike, env: Env): Promise<void> {
    await handleQueueBatch(batch, env);
  },

  /** Cron cleanup (hourly trigger in wrangler.toml): delete reports past
   *  their 72h expiry and jobs older than 72h, D1 or in-memory. */
  async scheduled(
    controller: { scheduledTime?: number }, env: Env,
  ): Promise<{ history: number; jobs: number }> {
    const nowIso = new Date(controller?.scheduledTime ?? Date.now()).toISOString();
    return getStore(env).cleanupExpired(nowIso);
  },
};
