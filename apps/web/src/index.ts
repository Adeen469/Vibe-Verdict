import { auditRepo } from "./repo-audit";
import { auditUrl } from "./url-audit";
import { checkRateLimit } from "./rate-limit";
import { enqueueAuditJob, handleQueueBatch } from "./audit-queue";
import { deleteArtifact, getArtifact, putArtifact } from "./artifacts";
import type { QueueBatchLike } from "./bindings";
import { claimPairingCodeFor, issuePairingCodeFor, verifyAgentTokenFor } from "./agent-pairing";
import {
  AuthUnavailable, authConfig, buildAuthorizeUrl, clearSessionCookie,
  clearStateCookie, completeLogin, currentUser, githubTokenFor, logout,
  providerEnabled, publicUser, sessionCookie, type Provider,
} from "./auth";
import { emailConfig, reportEmailText, sendEmail } from "./email";
import { captureError, parseDsn } from "./sentry";
import { turnstileEnabled, verifyTurnstile } from "./turnstile";
import type { Env } from "./types";
import { RETENTION_MS, getStore, newId } from "./store";

const SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy":
    "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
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
export function parseAuditRequest(body: unknown):
  { kind: "url" | "repo"; target: string; turnstileToken?: string } {
  if (typeof body !== "object" || body === null || Array.isArray(body))
    throw new Error("Body must be a JSON object");
  const keys = Object.keys(body);
  if (!keys.includes("kind") || !keys.includes("target") ||
      keys.some((k) => !["kind", "target", "turnstileToken"].includes(k)))
    throw new Error("Only {kind, target, turnstileToken?} are allowed");
  const { kind, target, turnstileToken } = body as Record<string, unknown>;
  if (kind !== "url" && kind !== "repo") throw new Error('kind must be "url" or "repo"');
  if (typeof target !== "string" || !target.trim() || target.length > 2048)
    throw new Error("target must be a non-empty string up to 2048 chars");
  if (turnstileToken !== undefined &&
      (typeof turnstileToken !== "string" || turnstileToken.length > 4096))
    throw new Error("turnstileToken must be a string up to 4096 chars");
  return { kind, target: target.trim(),
           ...(turnstileToken ? { turnstileToken } : {}) };
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/api/health")
      return json({ ok: true, service: "vibe-verdict",
        bindings: { db: !!env.DB, kv: !!env.RATE_LIMIT_KV,
          queue: !!env.AUDIT_QUEUE, r2: !!env.REPORTS_BUCKET },
        features: { authGoogle: authConfig(env).google,
          authGithub: authConfig(env).github,
          authRequired: authConfig(env).required,
          turnstile: turnstileEnabled(env), email: emailConfig(env).enabled,
          sentry: !!parseDsn(env.SENTRY_DSN) } });

    if (url.pathname === "/api/config" && req.method === "GET") {
      const a = authConfig(env);
      return json({
        auth: { google: a.google, github: a.github, required: a.required,
                reason: a.reason },
        turnstileSiteKey: env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET
          ? env.TURNSTILE_SITE_KEY : null,
        email: emailConfig(env),
        agent: { releasePublished: false,
          reason: "Agent release archive is not published yet — run the agent " +
            "from the GitHub repo (apps/agent) until a release is published.",
          repoUrl: "https://github.com/Adeen469/Vibe-Verdict" },
      });
    }
    const loginMatch = url.pathname.match(/^\/api\/auth\/(google|github)$/);
    if (loginMatch && req.method === "GET") {
      const provider = loginMatch[1] as Provider;
      if (!providerEnabled(env, provider))
        return json({ error: "Login disabled", reason: authConfig(env).reason }, 503);
      const { url: authorizeUrl, stateCookie } =
        await buildAuthorizeUrl(env, provider, url.origin);
      return withHeaders(new Response(null, { status: 302, headers: {
        location: authorizeUrl, "set-cookie": stateCookie,
        "cache-control": "no-store" } }));
    }
    const cbMatch = url.pathname.match(/^\/api\/auth\/callback\/(google|github)$/);
    if (cbMatch && req.method === "GET") {
      const provider = cbMatch[1] as Provider;
      if (!providerEnabled(env, provider))
        return json({ error: "Login disabled", reason: authConfig(env).reason }, 503);
      try {
        const { sessionToken } = await completeLogin(env, req, provider);
        const h = new Headers({ location: "/?login=ok", "cache-control": "no-store" });
        h.append("set-cookie", sessionCookie(sessionToken));
        h.append("set-cookie", clearStateCookie());
        return withHeaders(new Response(null, { status: 302, headers: h }));
      } catch (e) {
        const reason = e instanceof AuthUnavailable ? e.message
          : "Login could not be completed. Please try again.";
        const h = new Headers({ "cache-control": "no-store" });
        h.append("set-cookie", clearStateCookie());
        return withHeaders(new Response(JSON.stringify(
          { error: "Login failed", reason }),
          { status: 400, headers: { ...Object.fromEntries(h),
            "content-type": "application/json",
            "set-cookie": clearStateCookie() } }));
      }
    }
    if (url.pathname === "/api/auth/logout" && req.method === "POST") {
      await logout(env, req);
      return json({ ok: true }, 200, { "set-cookie": clearSessionCookie() });
    }
    if (url.pathname === "/api/me" && req.method === "GET") {
      const user = await currentUser(env, req);
      const a = authConfig(env);
      return json({ user: user ? publicUser(user) : null,
        auth: { google: a.google, github: a.github, required: a.required,
                reason: a.reason } });
    }

    if (url.pathname === "/api/audit") {
      if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
      if (!/^application\/json\s*(;|$)/i.test(req.headers.get("content-type") ?? ""))
        return json({ error: "Content-Type must be application/json" }, 415);
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      const gate = await checkRateLimit(env, ip);
      if (!gate.ok)
        return json({ error: "Rate limit exceeded" }, 429, { "retry-after": String(gate.retryAfterSec) });
      let parsed: ReturnType<typeof parseAuditRequest>;
      try {
        const buf = await req.arrayBuffer();
        if (buf.byteLength > 4096) throw new Error("Request body too large");
        const text = new TextDecoder().decode(buf);
        parsed = parseAuditRequest(JSON.parse(text));
      } catch (e) {
        return json({ error: e instanceof Error ? e.message : "Invalid request" }, 400);
      }
      const user = await currentUser(env, req);
      if (authConfig(env).required && !user)
        return json({ error: "Login required",
          reason: authConfig(env).reason ??
            "Registration is compulsory — log in with Google or GitHub first." }, 401);
      const ts = await verifyTurnstile(env, parsed.turnstileToken, ip);
      if (!ts.ok) return json({ error: ts.reason ?? "Turnstile verification failed" }, 403);
      try {
        const report = parsed.kind === "url"
          ? await auditUrl(parsed.target)
          : await auditRepo(parsed.target, env,
              { githubToken: await githubTokenFor(env, user) });
        const now = new Date();
        const historyId = newId();
        await getStore(env).saveHistory({
          id: historyId, userId: user?.id ?? null,
          kind: parsed.kind, target: parsed.target,
          score: report.score, verdict: report.verdict, report,
          createdAt: now.toISOString(),
          expiresAt: new Date(now.getTime() + RETENTION_MS).toISOString(),
        }).catch(() => {}); // history failure must not fail the audit
        return json({ ...report, historyId });
      } catch (e) {
        const msg = e instanceof Error ? e.message : "Audit failed";
        const clientError = /^(Invalid URL|Only |URLs with|That host|Private\/|Numeric|A public|Enter a|Repo not found|Too many)/.test(msg);
        if (!clientError) await captureError(env, e, "audit");
        return json({ error: clientError ? msg : "Audit could not be completed" }, clientError ? 400 : 502);
      }
    }
    if (url.pathname === "/api/agent/pair/code" && req.method === "POST") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!(await checkRateLimit(env, ip)).ok) return json({ error: "Rate limit exceeded" }, 429);
      const user = await currentUser(env, req);
      if (authConfig(env).required && !user)
        return json({ error: "Login required", reason: authConfig(env).reason }, 401);
      try { return json(await issuePairingCodeFor(env, user?.id ?? null)); }
      catch (e) { await captureError(env, e, "pair-code");
        return json({ error: "Could not issue pairing code" }, 502); }
    }
    if (url.pathname === "/api/agent/pair/claim" && req.method === "POST") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!(await checkRateLimit(env, ip)).ok) return json({ error: "Rate limit exceeded" }, 429);
      try {
        const buf = await req.arrayBuffer();
        if (buf.byteLength > 1024) throw new Error("Invalid pairing code");
        const body = JSON.parse(new TextDecoder().decode(buf)) as { code?: unknown };
        if (typeof body.code !== "string") throw new Error("Invalid pairing code");
        return json({ token: await claimPairingCodeFor(env, body.code) });
      } catch { return json({ error: "Invalid or expired pairing code" }, 400); }
    }
    if (url.pathname === "/api/agent/whoami") {
      const auth = req.headers.get("authorization") ?? "";
      const ok = await verifyAgentTokenFor(env, auth.startsWith("Bearer ") ? auth.slice(7) : null);
      return ok ? json({ ok: true, agent: true }) : json({ error: "Unauthorized" }, 401);
    }

    const store = getStore(env);
    const agentAuthed = async () => {
      const auth = req.headers.get("authorization") ?? "";
      return verifyAgentTokenFor(env, auth.startsWith("Bearer ") ? auth.slice(7) : null);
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
    if (url.pathname === "/api/report/email" && req.method === "POST") {
      const cfg = emailConfig(env);
      if (!cfg.enabled)
        return json({ error: "Email disabled", reason: cfg.reason }, 503);
      const user = await currentUser(env, req);
      if (!user?.email)
        return json({ error: "Login required",
          reason: "Log in first — the report is emailed only to your own account email." }, 401);
      try {
        const body = await readJson(4096);
        const historyId = typeof body.historyId === "string" ? body.historyId : "";
        if (!/^[0-9a-f-]{36}$/.test(historyId))
          return json({ error: "Body must be {historyId}" }, 400);
        const entry = await store.getHistory(historyId);
        if (!entry || (entry.userId && entry.userId !== user.id))
          return json({ error: "Not found" }, 404);
        const report = entry.report as { target: string; score: number;
          verdict: string; scopeNote?: string;
          findings?: { severity: string; title: string }[] };
        const sent = await sendEmail(env, user.email,
          `Vibe Verdict report: ${report.target} — ${report.score}/100 ${report.verdict}`,
          reportEmailText(report));
        return sent.ok ? json({ ok: true, to: user.email })
          : json({ error: "Email send failed", reason: sent.reason }, 502);
      } catch (e) { await captureError(env, e, "report-email");
        return json({ error: "Email could not be sent" }, 502); }
    }
    if (url.pathname === "/api/history" && req.method === "GET") {
      const user = await currentUser(env, req);
      if (authConfig(env).required && !user)
        return json({ error: "Login required", reason: authConfig(env).reason }, 401);
      return json({ items: await store.listHistory(50, user?.id ?? null) });
    }
    const histMatch = url.pathname.match(/^\/api\/history\/([0-9a-f-]{36})$/);
    if (histMatch && req.method === "GET") {
      const entry = await store.getHistory(histMatch[1]);
      const user = await currentUser(env, req);
      if (!entry || (entry.userId && entry.userId !== user?.id))
        return json({ error: "Not found" }, 404);
      return json(entry);
    }
    if (histMatch && req.method === "DELETE") {
      const entry = await store.getHistory(histMatch[1]);
      const user = await currentUser(env, req);
      if (!entry || (entry.userId && entry.userId !== user?.id))
        return json({ error: "Not found" }, 404);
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
