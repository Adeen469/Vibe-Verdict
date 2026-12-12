import { checkRateLimit } from "./rate-limit";
import { handleQueueBatch } from "./audit-queue";
import { deleteArtifact, getArtifact, putArtifact } from "./artifacts";
import type { QueueBatchLike } from "./bindings";
import { agentTokenOwnerFor, claimPairingCodeFor, issuePairingCodeFor, revokeAgentTokenFor, verifyAgentTokenFor } from "./agent-pairing";
import {
  AuthConflict, AuthUnavailable, LoginStageError, EmailNotVerified, GENERIC_AUTH_MESSAGE,
  InvalidCredentials, authConfig, buildAuthorizeUrl, clearSessionCookie,
  clearStateCookie, completeLogin, currentUser, forgotPassword, getAuthStore,
  githubTokenFor, loginEmail, logout, providerEnabled, publicUser, resendVerification,
  resetPassword, safeReturnTo, sessionCookie, setPasswordForUser, signupEmail,
  verifyEmailToken, type OAuthProvider,
} from "./auth";
import {
  DEVICE_POLL_INTERVAL_SEC, TooManyDeviceCodes, allowDeviceTokenPoll,
  authorizeDeviceCodeFor, deviceAuthorizePage, issueAgentTokenForDevice,
  issueDeviceCodeFor, pollDeviceTokenFor,
} from "./device-auth";
import { sha256Hex } from "./crypto-util";
import { emailConfig, reportEmailText, sendEmail } from "./email";
import { captureError, parseDsn } from "./sentry";
import { cleanTurnstileValue, turnstileEnabled, verifyTurnstile } from "./turnstile";
import { AGENT_ZIP_BASE64, AGENT_ZIP_SHA256, AGENT_ZIP_SIZE } from "./agent-download";
import type { Env } from "./types";
import { getStore } from "./store";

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

/** Safe server-side diagnostic for device-flow failures: error class +
 *  message with any long hex (code/token hashes) redacted. Never logs
 *  codes, tokens, or secrets. Visible in `wrangler tail` / dashboard logs. */
function logDeviceError(stage: string, e: unknown) {
  const msg = (e instanceof Error ? `${e.name}: ${e.message}` : String(e))
    .replace(/[0-9a-f]{32,}/gi, "<redacted>").slice(0, 300);
  console.error(`device-auth ${stage} failed: ${msg}`);
}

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

const SECRET_RE = /(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})/g;
const cleanStr = (v: unknown, max: number) =>
  typeof v === "string" ? v.replace(SECRET_RE, "[redacted]").slice(0, max) : "";
/** Validate + cap + redact an agent job result before storing/showing it. */
export function sanitizeJobResult(body: Record<string, unknown>) {
  if (typeof body.ok !== "boolean" || typeof body.result !== "object" ||
      body.result === null || Array.isArray(body.result))
    throw new Error("Body must be {ok: boolean, result: object}");
  const r = body.result as Record<string, unknown>;
  const findings = Array.isArray(r.findings) ? r.findings.slice(0, 100).map((f) => {
    const o = (typeof f === "object" && f !== null ? f : {}) as Record<string, unknown>;
    return { category: cleanStr(o.category, 60) || "Sandbox",
      severity: ["critical","high","medium","low","pass","untested"].includes(String(o.severity))
        ? String(o.severity) : "untested",
      title: cleanStr(o.title, 200) || "Check",
      evidence: cleanStr(o.evidence, 1000), fix: cleanStr(o.fix, 500) };
  }) : [];
  return { ok: body.ok, result: {
    status: ["done","blocked","failed"].includes(String(r.status)) ? String(r.status) : (body.ok ? "done" : "failed"),
    ...(cleanStr(r.stack, 60) ? { stack: cleanStr(r.stack, 60) } : {}),
    summary: cleanStr(r.summary, 2000) || (body.ok ? "Sandbox audit done." : "Sandbox audit did not complete."),
    findings } };
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if ((url.pathname === "/downloads/vibe-agent.zip" ||
         url.pathname === "/downloads/vibe-agent.zip.sha256") &&
        (req.method === "GET" || req.method === "HEAD")) {
      const isZip = url.pathname.endsWith(".zip");
      const body = isZip
        ? Uint8Array.from(atob(AGENT_ZIP_BASE64), (c) => c.charCodeAt(0))
        : `${AGENT_ZIP_SHA256}  vibe-agent.zip\n`;
      return withHeaders(new Response(req.method === "HEAD" ? null : body, {
        headers: {
          "content-type": isZip ? "application/zip" : "text/plain; charset=utf-8",
          "content-length": String(isZip ? AGENT_ZIP_SIZE : (body as string).length),
          "content-disposition": `attachment; filename="${isZip ? "vibe-agent.zip" : "vibe-agent.zip.sha256"}"`,
          "cache-control": "public, max-age=3600",
        },
      }));
    }
    if (url.pathname === "/api/health")
      return json({ ok: true, service: "vibe-verdict",
        bindings: { db: !!env.DB, kv: !!env.RATE_LIMIT_KV,
          queue: !!env.AUDIT_QUEUE, r2: !!env.REPORTS_BUCKET },
        features: { authGoogle: authConfig(env).google,
          authGithub: authConfig(env).github,
          authEmailPassword: authConfig(env).emailPassword,
          authRequired: authConfig(env).required,
          turnstile: turnstileEnabled(env), email: emailConfig(env).enabled,
          sentry: !!parseDsn(env.SENTRY_DSN) } });

    if (url.pathname === "/api/config" && req.method === "GET") {
      const a = authConfig(env);
      return json({
        auth: { google: a.google, github: a.github, emailPassword: a.emailPassword, required: a.required,
                reason: a.reason },
        turnstileSiteKey: cleanTurnstileValue(env.TURNSTILE_SITE_KEY) &&
            turnstileEnabled(env)
          ? cleanTurnstileValue(env.TURNSTILE_SITE_KEY) : null,
        email: emailConfig(env),
        agent: { releasePublished: true,
          downloadUrl: "/downloads/vibe-agent.zip",
          sha256: AGENT_ZIP_SHA256, sizeBytes: AGENT_ZIP_SIZE,
          repoUrl: "https://github.com/Adeen469/Vibe-Verdict" },
      });
    }
    const loginMatch = url.pathname.match(/^\/api\/auth\/(google|github)$/);
    if (loginMatch && req.method === "GET") {
      const provider = loginMatch[1] as OAuthProvider;
      if (!providerEnabled(env, provider))
        return json({ error: "Login disabled", reason: authConfig(env).reason }, 503);
      const { url: authorizeUrl, stateCookie } =
        await buildAuthorizeUrl(env, provider, url.origin, null,
          safeReturnTo(url.searchParams.get("next")));
      return withHeaders(new Response(null, { status: 302, headers: {
        location: authorizeUrl, "set-cookie": stateCookie,
        "cache-control": "no-store" } }));
    }
    const connectMatch = url.pathname.match(/^\/api\/auth\/connect\/(google|github)$/);
    if (connectMatch && req.method === "GET") {
      const provider = connectMatch[1] as OAuthProvider;
      if (!providerEnabled(env, provider))
        return json({ error: "Login disabled", reason: authConfig(env).reason }, 503);
      const user = await currentUser(env, req);
      if (!user)
        return json({ error: "Login required",
          reason: "Log in first, then connect the other account to the same Vibe Verdict account." }, 401);
      const { url: authorizeUrl, stateCookie } =
        await buildAuthorizeUrl(env, provider, url.origin, user.id,
          safeReturnTo(url.searchParams.get("next")));
      return withHeaders(new Response(null, { status: 302, headers: {
        location: authorizeUrl, "set-cookie": stateCookie,
        "cache-control": "no-store" } }));
    }
    const cbMatch = url.pathname.match(/^\/api\/auth\/callback\/(google|github)$/);
    if (cbMatch && req.method === "GET") {
      const provider = cbMatch[1] as OAuthProvider;
      if (!providerEnabled(env, provider))
        return json({ error: "Login disabled", reason: authConfig(env).reason }, 503);
      try {
        const { sessionToken, returnTo } = await completeLogin(env, req, provider);
        const h = new Headers({ location: returnTo ?? "/?login=ok", "cache-control": "no-store" });
        h.append("set-cookie", sessionCookie(sessionToken));
        h.append("set-cookie", clearStateCookie());
        return withHeaders(new Response(null, { status: 302, headers: h }));
      } catch (e) {
        // Safe diagnostics: stage code + error name/message only.
        // Never log code/state/token/secret values.
        const code = e instanceof LoginStageError ? e.code
          : e instanceof AuthConflict ? "account_conflict"
          : e instanceof AuthUnavailable ? "auth_unavailable" : "login_failed";
        console.error("oauth_callback_failed", provider, code,
          e instanceof Error ? `${e.name}: ${e.message}` : "unknown error");
        const reason = e instanceof AuthUnavailable || e instanceof AuthConflict
          ? e.message : "Login could not be completed. Please try again.";
        const h = new Headers({ "cache-control": "no-store" });
        h.append("set-cookie", clearStateCookie());
        const providerError = e instanceof LoginStageError
          ? e.providerError : undefined;
        return withHeaders(new Response(JSON.stringify(
          { error: "Login failed", reason, code,
            ...(providerError ? { providerError } : {}) }),
          { status: e instanceof AuthConflict ? 409 : 400, headers: { ...Object.fromEntries(h),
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
        auth: { google: a.google, github: a.github, emailPassword: a.emailPassword, required: a.required,
                reason: a.reason } });
    }


    const emailAuthMatch = url.pathname.match(
      /^\/api\/auth\/(signup|login|verify-email|resend-verification|forgot-password|reset-password|set-password)$/);
    if (emailAuthMatch && req.method === "POST") {
      const action = emailAuthMatch[1];
      if (!authConfig(env).emailPassword)
        return json({ error: "Login disabled", reason: "Login coming soon." }, 503);
      if (!/^application\/json\s*(;|$)/i.test(req.headers.get("content-type") ?? ""))
        return json({ error: "Content-Type must be application/json" }, 415);
      const origin = req.headers.get("origin");
      if (origin && origin !== url.origin)
        return json({ error: "Forbidden" }, 403);
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      let body: Record<string, unknown>;
      try {
        const buf = await req.arrayBuffer();
        if (buf.byteLength > 4096) throw new Error("too large");
        body = JSON.parse(new TextDecoder().decode(buf)) as Record<string, unknown>;
        if (typeof body !== "object" || body === null || Array.isArray(body))
          throw new Error("bad body");
      } catch { return json({ error: "Invalid request" }, 400); }
      // Brute-force protection: per-IP and per-IP+email rate limits.
      const emailKey = typeof body.email === "string"
        ? await sha256Hex(body.email.trim().toLowerCase()) : "none";
      for (const key of [`auth:${ip}`, `auth:${ip}:${emailKey}`]) {
        const gate = await checkRateLimit(env, key);
        if (!gate.ok)
          return json({ error: "Too many attempts. Try again later." }, 429,
            { "retry-after": String(gate.retryAfterSec) });
      }
      if (["signup", "login", "forgot-password", "resend-verification"].includes(action)) {
        const ts = await verifyTurnstile(env,
          typeof body.turnstileToken === "string" ? body.turnstileToken : undefined, ip);
        if (!ts.ok) return json({ error: "Verification failed. Try again.",
          ...(ts.code ? { code: ts.code } : {}) }, 403);
      }
      try {
        if (action === "signup") {
          await signupEmail(env, url.origin, body.email, body.password);
          return json({ ok: true, message: GENERIC_AUTH_MESSAGE });
        }
        if (action === "resend-verification") {
          await resendVerification(env, url.origin, body.email);
          return json({ ok: true, message: GENERIC_AUTH_MESSAGE });
        }
        if (action === "forgot-password") {
          await forgotPassword(env, url.origin, body.email);
          return json({ ok: true, message: GENERIC_AUTH_MESSAGE });
        }
        if (action === "verify-email") {
          const ok = await verifyEmailToken(env, body.token);
          return ok ? json({ ok: true, message: "Email verified. You can log in now." })
            : json({ error: "That link is invalid or expired." }, 400);
        }
        if (action === "reset-password") {
          const ok = await resetPassword(env, body.token, body.password);
          return ok ? json({ ok: true, message: "Password updated. Log in with your new password." })
            : json({ error: "That link is invalid or expired." }, 400);
        }
        if (action === "login") {
          const { user, sessionToken } = await loginEmail(env, body.email, body.password);
          return json({ ok: true, user: publicUser(user) }, 200,
            { "set-cookie": sessionCookie(sessionToken) });
        }
        // set-password: logged-in user adds/changes password on SAME account
        const user = await currentUser(env, req);
        if (!user) return json({ error: "Login required" }, 401);
        const r = await setPasswordForUser(env, url.origin, user, body.password,
          body.currentPassword, body.email);
        return json({ ok: true, verificationRequired: r.verificationRequired,
          message: r.verificationRequired
            ? "Password set. Verify your email using the link we sent before using it to log in."
            : "Password set on your account." });
      } catch (e) {
        if (e instanceof InvalidCredentials)
          return json({ error: e.message }, 401);
        if (e instanceof EmailNotVerified)
          return json({ error: e.message }, 403);
        if (e instanceof AuthConflict)
          return json({ error: e.message }, 409);
        if (e instanceof AuthUnavailable)
          return json({ error: "Login disabled", reason: "Login coming soon." }, 503);
        if (e instanceof Error && /valid email|Password must|too weak/.test(e.message))
          return json({ error: e.message }, 400);
        await captureError(env, e, "email-auth");
        return json({ error: "Something went wrong. Try again." }, 502);
      }
    }

    // Pivot (2026-12-12): website audits were removed. All testing runs in
    // the CLI agent; the website is the download + login place. The audit
    // modules (src/url-audit.ts, src/repo-audit.ts) stay as the reference
    // implementation for the CLI — they are just no longer invoked here.
    if (url.pathname === "/api/audit") {
      return json({
        error: "Website audits were removed",
        reason: "Website audits were removed — run the audit in the CLI agent: vibe-agent audit owner/repo",
      }, 410);
    }

    // --- Device authorization flow (CLI login, RFC 8628-style) -------------
    if (url.pathname === "/api/auth/device/code" && req.method === "POST") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      const gate = await checkRateLimit(env, `device-code:${ip}`);
      if (!gate.ok)
        return json({ error: "Too many attempts. Try again later." }, 429,
          { "retry-after": String(gate.retryAfterSec) });
      try {
        return json(await issueDeviceCodeFor(env, url.origin, ip));
      } catch (e) {
        if (e instanceof TooManyDeviceCodes)
          return json({ error: e.message }, 429);
        logDeviceError("code", e);
        await captureError(env, e, "device-code");
        return json({ error: "Could not issue a login code" }, 502);
      }
    }
    if (url.pathname === "/authorize/device" && req.method === "GET") {
      return withHeaders(new Response(deviceAuthorizePage(), {
        headers: { "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store" } }));
    }
    if (url.pathname === "/api/auth/device/authorize" && req.method === "POST") {
      if (!/^application\/json\s*(;|$)/i.test(req.headers.get("content-type") ?? ""))
        return json({ error: "Content-Type must be application/json" }, 415);
      const origin = req.headers.get("origin");
      if (origin && origin !== url.origin)
        return json({ error: "Forbidden" }, 403);
      const user = await currentUser(env, req);
      if (!user)
        return json({ error: "Login required",
          reason: "Log in first, then enter the code your agent showed you." }, 401);
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      const gate = await checkRateLimit(env, `device-authorize:${ip}`);
      if (!gate.ok)
        return json({ error: "Too many attempts. Try again later." }, 429,
          { "retry-after": String(gate.retryAfterSec) });
      try {
        const buf = await req.arrayBuffer();
        if (buf.byteLength > 1024) throw new Error("too large");
        const body = JSON.parse(new TextDecoder().decode(buf)) as { user_code?: unknown };
        const ok = await authorizeDeviceCodeFor(env, body.user_code, user.id);
        return ok
          ? json({ ok: true,
              message: "Device authorized. You can close this page — your agent will pick up the login." })
          : json({ error: "That code is invalid, expired, or already used." }, 400);
      } catch (e) {
        if (e instanceof Error && /too large/.test(e.message))
          return json({ error: "Invalid request" }, 400);
        logDeviceError("authorize", e);
        await captureError(env, e, "device-authorize");
        return json({ error: "Could not authorize this device" }, 502);
      }
    }
    if (url.pathname === "/api/auth/device/token" && req.method === "POST") {
      if (!/^application\/json\s*(;|$)/i.test(req.headers.get("content-type") ?? ""))
        return json({ error: "Content-Type must be application/json" }, 415);
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!allowDeviceTokenPoll(ip))
        return json({ error: "slow_down", interval: DEVICE_POLL_INTERVAL_SEC }, 400);
      try {
        const buf = await req.arrayBuffer();
        if (buf.byteLength > 1024) throw new Error("too large");
        const body = JSON.parse(new TextDecoder().decode(buf)) as
          { device_code?: unknown; grant_type?: unknown };
        if (body.grant_type !== undefined && body.grant_type !== "device_code")
          return json({ error: "invalid_grant" }, 400);
        const poll = await pollDeviceTokenFor(env, body.device_code);
        if (poll.status === "pending")
          return json({ error: "authorization_pending" }, 400);
        if (poll.status === "slow_down")
          return json({ error: "slow_down", interval: DEVICE_POLL_INTERVAL_SEC }, 400);
        if (poll.status === "invalid")
          return json({ error: "invalid_grant" }, 400);
        // Authorized: issue the agent token (same issuance as pairing).
        // The device code / agent token are never logged.
        const agentToken = await issueAgentTokenForDevice(env, poll.userId);
        return json({ agent_token: agentToken, token_type: "Bearer" });
      } catch (e) {
        logDeviceError("token", e);
        return json({ error: "invalid_grant" }, 400);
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
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
      const owner = await agentTokenOwnerFor(env, token);
      if (owner === undefined) return json({ error: "Unauthorized" }, 401);
      let user = null;
      if (owner) {
        try { const u = await getAuthStore(env).userById(owner); user = u ? publicUser(u) : null; } catch { user = null; }
      }
      return json({ ok: true, agent: true, ...(user ? { user } : {}) });
    }
    // Agent logout: revoke the Bearer agent token server-side (whoami, job
    // claim and GitHub-token fetch all stop accepting it). The CLI also
    // deletes its local copy. Already-invalid tokens get 401.
    if (url.pathname === "/api/agent/logout" && req.method === "POST") {
      const auth = req.headers.get("authorization") ?? "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
      const revoked = await revokeAgentTokenFor(env, token);
      return revoked ? json({ ok: true }) : json({ error: "Unauthorized" }, 401);
    }

    const store = getStore(env);
    const agentOwner = async () => {
      const auth = req.headers.get("authorization") ?? "";
      return agentTokenOwnerFor(env, auth.startsWith("Bearer ") ? auth.slice(7) : null);
    };
    // The user's OWN agent fetches the GitHub token linked to its account so
    // it can clone private repos. Sent only over TLS to the authenticated
    // agent, never logged, rate-limited; 404 when no GitHub is linked.
    if (url.pathname === "/api/agent/github-token" && req.method === "GET") {
      const ip = req.headers.get("cf-connecting-ip") ?? "local";
      if (!(await checkRateLimit(env, `github-token:${ip}`)).ok)
        return json({ error: "Rate limit exceeded" }, 429);
      const owner = await agentOwner();
      if (owner === undefined) return json({ error: "Unauthorized" }, 401);
      if (owner === null) return json({ error: "No GitHub account linked" }, 404);
      let user = null;
      try { user = await getAuthStore(env).userById(owner); } catch { user = null; }
      const token = await githubTokenFor(env, user);
      if (!token) return json({ error: "No GitHub account linked" }, 404);
      return json({ token });
    }
    const readJson = async (max: number) => {
      const buf = await req.arrayBuffer();
      if (buf.byteLength > max) throw new Error("Request body too large");
      return JSON.parse(new TextDecoder().decode(buf)) as Record<string, unknown>;
    };
    // Pivot (2026-12-12): website-created sandbox jobs were removed with
    // website audits. The CLI agent creates and runs audits itself;
    // claim/progress/result below stay for the legacy `vibe-agent start`
    // polling mode only.
    if (url.pathname === "/api/jobs" && req.method === "POST") {
      return json({
        error: "Website-created sandbox jobs were removed",
        reason: "Website-created sandbox jobs were removed — run the audit in the CLI agent: vibe-agent audit owner/repo",
      }, 410);
    }
    if (url.pathname === "/api/agent/jobs/claim" && req.method === "POST") {
      const owner = await agentOwner();
      if (owner === undefined) return json({ error: "Unauthorized" }, 401);
      const job = await store.claimJob(new Date().toISOString(), owner);
      return job ? json({ job: { id: job.id, kind: job.kind, target: job.target } })
                 : json({ job: null });
    }
    const progressMatch = url.pathname.match(/^\/api\/agent\/jobs\/([0-9a-f-]{36})\/progress$/);
    if (progressMatch && req.method === "POST") {
      const owner = await agentOwner();
      if (owner === undefined) return json({ error: "Unauthorized" }, 401);
      try {
        const body = await readJson(1024);
        const stage = ["cloning", "sandbox", "testing"].includes(String(body.stage))
          ? String(body.stage) : null;
        if (!stage) return json({ error: "Invalid stage" }, 400);
        const ok = await store.progressJob(progressMatch[1], stage, owner);
        return ok ? json({ ok: true, status: "running", stage })
                  : json({ error: "Job not in claimed state" }, 409);
      } catch { return json({ error: "Invalid request" }, 400); }
    }
    const resultMatch = url.pathname.match(/^\/api\/agent\/jobs\/([0-9a-f-]{36})\/result$/);
    if (resultMatch && req.method === "POST") {
      const owner = await agentOwner();
      if (owner === undefined) return json({ error: "Unauthorized" }, 401);
      try {
        const { ok, result } = sanitizeJobResult(await readJson(262_144));
        const done = await store.finishJob(resultMatch[1], ok, result, new Date().toISOString(), owner);
        return done ? json({ ok: true }) : json({ error: "Job not in claimed state" }, 409);
      } catch { return json({ error: "Invalid result" }, 400); }
    }
    const jobMatch = url.pathname.match(/^\/api\/jobs\/([0-9a-f-]{36})$/);
    if (jobMatch && req.method === "GET") {
      const job = await store.getJob(jobMatch[1]);
      const user = await currentUser(env, req);
      if (!job || (job.userId && job.userId !== user?.id))
        return json({ error: "Not found" }, 404);
      const { userId: _u, ...pub } = job;
      return json(pub);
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
    if (!env.ASSETS) return json({ error: "Service unavailable" }, 500);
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
