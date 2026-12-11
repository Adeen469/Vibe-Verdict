import { describe, expect, it } from "vitest";
// @ts-ignore - node:fs types not installed
import { readFileSync } from "node:fs";
// @ts-ignore - node:path types not installed
import { dirname, join } from "node:path";
// @ts-ignore - node:url types not installed
import { fileURLToPath } from "node:url";
const webRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
import worker from "../src/index";
import {
  LoginStageError, MemoryAuthStore, authConfig, buildAuthorizeUrl, completeLogin,
  currentUser, githubTokenFor, verifyStateCookie,
} from "../src/auth";
import { decryptSecret, encryptSecret, pkcePair } from "../src/crypto-util";
import { claimPairingCodeFor, issuePairingCodeFor, verifyAgentTokenFor } from "../src/agent-pairing";
import { auditRepo } from "../src/repo-audit";
import { verifyTurnstile } from "../src/turnstile";
import { emailConfig, sendEmail, type SocketLike } from "../src/email";
import { captureError, parseDsn } from "../src/sentry";
import type { D1Like } from "../src/store";
import type { Env } from "../src/types";

const AUTH_ENV: Env = {
  APP_SECRET: "test-app-secret-0123456789abcdef",
  GOOGLE_CLIENT_ID: "g-id", GOOGLE_CLIENT_SECRET: "g-secret",
  GITHUB_CLIENT_ID: "gh-id", GITHUB_CLIENT_SECRET: "gh-secret",
};
const get = (path: string, env: Env, headers: Record<string, string> = {}) =>
  worker.fetch(new Request(`https://site.example${path}`, { headers }), env);
const post = (path: string, env: Env, body: unknown, headers: Record<string, string> = {}) =>
  worker.fetch(new Request(`https://site.example${path}`, {
    method: "POST", headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  }), env);

describe("auth disabled state (no secrets)", () => {
  it("config/me/health report disabled + reason, no secret values", async () => {
    const cfg = await (await get("/api/config", {})).json() as
      { auth: { google: boolean; reason: string }; turnstileSiteKey: unknown;
        email: { enabled: boolean }; agent: { releasePublished: boolean; downloadUrl: string; sha256: string } };
    expect(cfg.auth.google).toBe(false);
    expect(cfg.auth.reason).toBe("Login coming soon.");
    expect(cfg.auth.reason).not.toContain("APP_SECRET");
    expect(cfg.auth.reason).not.toContain("docs/");
    expect(cfg.turnstileSiteKey).toBeNull();
    expect(cfg.email.enabled).toBe(false);
    expect(cfg.agent.releasePublished).toBe(true);
    expect(cfg.agent.downloadUrl).toBe("/downloads/vibe-agent.zip");
    expect(cfg.agent.sha256).toMatch(/^[0-9a-f]{64}$/);
    const dl = await get("/downloads/vibe-agent.zip", {});
    expect(dl.headers.get("content-type")).toBe("application/zip");
    const bytes = new Uint8Array(await dl.arrayBuffer());
    expect(bytes[0]).toBe(0x50); expect(bytes[1]).toBe(0x4b); // PK zip magic
    const me = await (await get("/api/me", {})).json() as { user: unknown };
    expect(me.user).toBeNull();
    const login = await get("/api/auth/google", {});
    expect(login.status).toBe(503);
    expect(((await login.json()) as { reason: string }).reason).toBe("Login coming soon.");
    expect(authConfig({}).required).toBe(false);
  });
  it("website audit removed (pivot): /api/audit and POST /api/jobs are 410", async () => {
    const audit = await post("/api/audit", { AUTH_REQUIRED: "true" },
      { kind: "repo", target: "a/b" });
    expect(audit.status).toBe(410);
    const body = await audit.json() as { error: string; reason: string };
    expect(body.reason).toContain("vibe-agent audit owner/repo");
    const jobs = await post("/api/jobs", {}, { kind: "repo", target: "a/b" });
    expect(jobs.status).toBe(410);
    expect(((await jobs.json()) as { reason: string }).reason)
      .toContain("vibe-agent audit owner/repo");
  });
});

describe("OAuth state + PKCE + session", () => {
  it("authorize URL carries state + S256 challenge; state cookie verifies", async () => {
    const { url, stateCookie } = await buildAuthorizeUrl(AUTH_ENV, "github", "https://site.example");
    const u = new URL(url);
    expect(u.origin + u.pathname).toBe("https://github.com/login/oauth/authorize");
    expect(u.searchParams.get("code_challenge_method")).toBe("S256");
    expect(u.searchParams.get("scope")).toContain("repo");
    const state = u.searchParams.get("state")!;
    const req = new Request("https://site.example/cb", {
      headers: { cookie: stateCookie.split(";")[0] } });
    const { verifier } = await verifyStateCookie(AUTH_ENV, req, "github", state);
    expect(verifier.length).toBeGreaterThan(20);
    await expect(verifyStateCookie(AUTH_ENV, req, "github", "wrong")).rejects.toThrow();
    await expect(verifyStateCookie(AUTH_ENV, req, "google", state)).rejects.toThrow();
    const { verifier: v, challenge } = await pkcePair();
    expect(challenge).not.toContain(v);
  });

  it("full GitHub login (mocked provider): session cookie, /api/me, encrypted token", async () => {
    const { url, stateCookie } = await buildAuthorizeUrl(AUTH_ENV, "github", "https://site.example");
    const state = new URL(url).searchParams.get("state");
    const fetchImpl = (async (input: string | URL) => {
      const u = String(input);
      if (u.includes("access_token"))
        return Response.json({ access_token: "gho_testtoken123" });
      if (u.endsWith("/user"))
        return Response.json({ id: 42, login: "bilal", email: null, name: "Bilal" });
      if (u.endsWith("/user/emails"))
        return Response.json([{ email: "b@example.com", primary: true, verified: true }]);
      throw new Error("unexpected " + u);
    }) as typeof fetch;
    const req = new Request(
      `https://site.example/api/auth/callback/github?code=abc&state=${state}`,
      { headers: { cookie: stateCookie.split(";")[0] } });
    const { user, sessionToken } = await completeLogin(AUTH_ENV, req, "github", fetchImpl);
    expect(user.email).toBe("b@example.com");
    expect(user.githubTokenEnc).toBeTruthy();
    expect(user.githubTokenEnc).not.toContain("gho_testtoken123");
    expect(await githubTokenFor(AUTH_ENV, user)).toBe("gho_testtoken123");
    const meReq = new Request("https://site.example/api/me", {
      headers: { cookie: `vv_session=${sessionToken}` } });
    expect((await currentUser(AUTH_ENV, meReq))?.id).toBe(user.id);
    const me = await (await get("/api/me", AUTH_ENV,
      { cookie: `vv_session=${sessionToken}` })).json() as
      { user: { email: string } };
    expect(me.user.email).toBe("b@example.com");
    expect(JSON.stringify(me)).not.toContain("gho_");
  });

  it("Google token failure -> stage code, no secret/code leak", async () => {
    const { url, stateCookie } = await buildAuthorizeUrl(
      { ...AUTH_ENV, GOOGLE_CLIENT_SECRET: " g-secret\n" }, "google", "https://site.example");
    const state = new URL(url).searchParams.get("state");
    const fetchImpl = (async () =>
      Response.json({ error: "invalid_client" }, { status: 401 })) as typeof fetch;
    const req = new Request(
      `https://site.example/api/auth/callback/google?code=secretcode&state=${state}`,
      { headers: { cookie: stateCookie.split(";")[0] } });
    const err = await completeLogin(AUTH_ENV, req, "google", fetchImpl)
      .catch((e: unknown) => e) as LoginStageError;
    expect(err).toBeInstanceOf(LoginStageError);
    expect(err.code).toBe("token_exchange_failed");
    expect(err.providerError).toBe("invalid_client");
    expect(err.message).toContain("invalid_client");
    expect(err.message).not.toContain("secretcode");
    expect(err.message).not.toContain("g-secret");
  });
  it("GitHub token failure (HTTP 200 + error JSON) -> providerError", async () => {
    const { url, stateCookie } = await buildAuthorizeUrl(AUTH_ENV, "github", "https://site.example");
    const state = new URL(url).searchParams.get("state");
    const fetchImpl = (async () =>
      Response.json({ error: "bad_verification_code" })) as typeof fetch;
    const req = new Request(
      `https://site.example/api/auth/callback/github?code=secretcode&state=${state}`,
      { headers: { cookie: stateCookie.split(";")[0] } });
    const err = await completeLogin(AUTH_ENV, req, "github", fetchImpl)
      .catch((e: unknown) => e) as LoginStageError;
    expect(err.code).toBe("token_exchange_failed");
    expect(err.providerError).toBe("bad_verification_code");
    expect(err.message).not.toContain("secretcode");
    expect(err.message).not.toContain("gh-secret");
  });
  it("quoted/whitespace-pasted secrets are cleaned before use", async () => {
    const { url } = await buildAuthorizeUrl(
      { ...AUTH_ENV, GITHUB_CLIENT_ID: '  "gh-id"  ' }, "github", "https://site.example");
    expect(new URL(url).searchParams.get("client_id")).toBe("gh-id");
    expect(authConfig({ ...AUTH_ENV,
      GOOGLE_CLIENT_SECRET: "'g-secret'\n" }).google).toBe(true);
  });
  it("AES-GCM roundtrip; wrong secret fails closed", async () => {
    const enc = await encryptSecret("s1", "token-value");
    expect(await decryptSecret("s1", enc)).toBe("token-value");
    expect(await decryptSecret("s2", enc)).toBeNull();
  });
  it("memory auth store session expiry", async () => {
    const s = new MemoryAuthStore();
    const u = await s.upsertUser({ provider: "google", providerId: "1",
      email: "a@b.c", name: "A", githubTokenEnc: null });
    await s.createSession(u.id, "hash", new Date(Date.now() - 1000).toISOString());
    expect(await s.userForSession("hash", new Date().toISOString())).toBeNull();
  });
});

// Minimal fake D1 for pairing tables (pattern-matched SQL).
function fakePairingDb() {
  const codes = new Map<string, { expires: string; claimed: number; user: string | null }>();
  const tokens = new Map<string, { revoked: number; user: string | null }>();
  const db: D1Like = { prepare: (sql) => ({ bind: (...v) => ({
    run: async () => {
      if (sql.startsWith("DELETE FROM pairing_codes WHERE expires_at")) {
        for (const [k, r] of codes) if (r.expires < String(v[0])) codes.delete(k);
        return { meta: { changes: 0 } };
      }
      if (sql.startsWith("INSERT INTO pairing_codes")) {
        if (codes.has(String(v[0]))) throw new Error("UNIQUE constraint failed");
        codes.set(String(v[0]), { expires: String(v[1]), claimed: 0,
          user: v[3] ? String(v[3]) : null });
        return { meta: { changes: 1 } };
      }
      if (sql.startsWith("UPDATE pairing_codes")) {
        const r = codes.get(String(v[0]));
        if (r && !r.claimed && r.expires > String(v[1])) {
          r.claimed = 1; return { meta: { changes: 1 } };
        }
        return { meta: { changes: 0 } };
      }
      if (sql.startsWith("DELETE FROM pairing_codes WHERE code_hash")) {
        codes.delete(String(v[0])); return { meta: { changes: 1 } };
      }
      if (sql.startsWith("INSERT INTO agent_tokens")) {
        tokens.set(String(v[0]), { revoked: 0, user: v[3] ? String(v[3]) : null });
        return { meta: { changes: 1 } };
      }
      return { meta: { changes: 0 } };
    },
    first: async () => {
      if (sql.includes("FROM pairing_codes"))
        return { user_id: codes.get(String(v[0]))?.user ?? null } as never;
      if (sql.includes("FROM agent_tokens")) {
        const t = tokens.get(String(v[0]));
        return (t && !t.revoked ? { token_hash: v[0] } : null) as never;
      }
      return null;
    },
    all: async () => ({ results: [] }),
  }) }) };
  return { db, codes, tokens };
}

describe("pairing D1 wiring", () => {
  it("issue -> claim once -> token verifies; second claim and expiry fail", async () => {
    const { db, codes, tokens } = fakePairingDb();
    const env: Env = { DB: db };
    const { code, storage } = await issuePairingCodeFor(env, "user-1");
    expect(storage).toBe("d1");
    expect([...codes.keys()][0]).not.toBe(code); // hashed at rest
    const token = await claimPairingCodeFor(env, code);
    expect(await verifyAgentTokenFor(env, token)).toBe(true);
    expect([...tokens.values()][0].user).toBe("user-1");
    await expect(claimPairingCodeFor(env, code)).rejects.toThrow();
    const second = await issuePairingCodeFor(env, null, Date.now() - 11 * 60_000);
    await expect(claimPairingCodeFor(env, second.code)).rejects.toThrow();
    expect(await verifyAgentTokenFor(env, "0".repeat(64))).toBe(false);
  });
});

describe("private repo audit token use (mocked GitHub)", () => {
  it("sends user token, audits private repo, never echoes token", async () => {
    const seenAuth: (string | null)[] = [];
    const fetchImpl = (async (input: string | URL, init?: RequestInit) => {
      seenAuth.push(new Headers(init?.headers).get("authorization"));
      const u = String(input);
      if (u.endsWith("/repos/me/secret"))
        return Response.json({ default_branch: "main", private: true });
      if (u.includes("/git/trees/"))
        return Response.json({ tree: [
          { path: "README.md", type: "blob" }, { path: "LICENSE", type: "blob" },
          { path: ".gitignore", type: "blob" }] });
      if (u.includes("/contents/.gitignore"))
        return Response.json({ content: btoa(".env*\n"), size: 6 });
      return new Response("{}", { status: 404 });
    }) as typeof fetch;
    const report = await auditRepo("me/secret", {}, { githubToken: "gho_priv", fetchImpl });
    expect(report.target).toBe("me/secret");
    expect(seenAuth.every((a) => a === "Bearer gho_priv")).toBe(true);
    expect(JSON.stringify(report)).not.toContain("gho_priv");
  });
});

describe("turnstile", () => {
  it("disabled without secret; enforced with secret", async () => {
    expect((await verifyTurnstile({}, null, "1.2.3.4")).ok).toBe(true);
    const env: Env = { TURNSTILE_SECRET: "s" };
    expect((await verifyTurnstile(env, null, "1.2.3.4")).ok).toBe(false);
    const okFetch = (async () => Response.json({ success: true })) as typeof fetch;
    const badFetch = (async () => Response.json({ success: false })) as typeof fetch;
    expect((await verifyTurnstile(env, "tok", "1.2.3.4", okFetch)).ok).toBe(true);
    expect((await verifyTurnstile(env, "tok", "1.2.3.4", badFetch)).ok).toBe(false);
  });
  it("surfaces safe Cloudflare error codes; cleans quoted secret", async () => {
    let seenSecret = "";
    const dupFetch = (async (_u: unknown, init: { body: URLSearchParams }) => {
      seenSecret = init.body.get("secret") ?? "";
      return Response.json({ success: false,
        "error-codes": ["timeout-or-duplicate"] });
    }) as unknown as typeof fetch;
    const r = await verifyTurnstile({ TURNSTILE_SECRET: ' "s3cr3t" ' },
      "tok", "1.2.3.4", dupFetch);
    expect(r.ok).toBe(false);
    expect(r.code).toBe("timeout-or-duplicate");
    expect(r.reason).toContain("timeout-or-duplicate");
    expect(seenSecret).toBe("s3cr3t");
    expect(JSON.stringify(r)).not.toContain("s3cr3t");
    const missing = await verifyTurnstile({ TURNSTILE_SECRET: "s" }, null, "1.2.3.4");
    expect(missing.code).toBe("missing-input-response");
  });
  it("app.js consumes token once and resets widget after attempts", () => {
    const js = readFileSync(join(webRoot, "public/app.js"), "utf8");
    expect(js).toContain("vvConsumeTurnstileToken");
    expect(js).toContain("window.turnstile.reset");
    expect(js).toContain("'expired-callback'");
    expect(js).toContain("'error-callback'");
  });
});

describe("email", () => {
  it("disabled path: config + endpoint 503 with reason, no fake success", async () => {
    expect(emailConfig({}).enabled).toBe(false);
    expect((await sendEmail({}, "a@b.c", "s", "t")).ok).toBe(false);
    const res = await post("/api/report/email", {}, { historyId: "x" });
    expect(res.status).toBe(503);
    expect(((await res.json()) as { reason: string }).reason).toBe("Email reports coming soon.");
  });
  it("SMTP protocol over fake socket: STARTTLS + AUTH LOGIN + DATA", async () => {
    const sent: string[] = [];
    const replies = ["220 hi\r\n", "250 ehlo\r\n", "220 tls\r\n", "250 ehlo\r\n",
      "334 user\r\n", "334 pass\r\n", "235 ok\r\n", "250 ok\r\n", "250 ok\r\n",
      "354 go\r\n", "250 queued\r\n", "221 bye\r\n"];
    // Fake server: greeting first, then one reply per client command
    // (shared across the STARTTLS socket swap, like a real connection).
    let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
    const pushReply = () => {
      const r = replies.shift();
      if (r && controller) controller.enqueue(new TextEncoder().encode(r));
    };
    const makeSocket = (): SocketLike => ({
      readable: new ReadableStream({
        start(c) { controller = c; if (!sent.length) pushReply(); },
      }),
      writable: new WritableStream({
        write(chunk) { sent.push(new TextDecoder().decode(chunk)); pushReply(); },
      }),
      startTls() { return makeSocket(); },
      close: async () => {},
    });
    const env: Env = { GMAIL_USER: "vv@gmail.com", GMAIL_APP_PASSWORD: "app-pass" };
    const r = await sendEmail(env, "user@example.com", "Report", "Score 90",
      () => makeSocket());
    expect(r.ok).toBe(true);
    const all = sent.join("");
    expect(all).toContain("STARTTLS");
    expect(all).toContain("AUTH LOGIN");
    expect(all).toContain(btoa("vv@gmail.com"));
    expect(all).not.toContain("app-pass"); // base64 only, never plaintext
    expect(all).toContain("Subject: Report");
  });
});

describe("sentry", () => {
  it("no DSN = no-op; DSN parses; envelope posted", async () => {
    expect(parseDsn(undefined)).toBeNull();
    expect(parseDsn("not a url")).toBeNull();
    expect(parseDsn("https://key@o1.ingest.sentry.io/123"))
      .toEqual({ host: "o1.ingest.sentry.io", projectId: "123", publicKey: "key" });
    expect(await captureError({}, new Error("x"), "test")).toBe(false);
    let url = "";
    const f = (async (input: string | URL) => { url = String(input); return new Response(null, { status: 200 }); }) as typeof fetch;
    expect(await captureError(
      { SENTRY_DSN: "https://key@o1.ingest.sentry.io/123" },
      new Error("boom"), "test", f)).toBe(true);
    expect(url).toContain("/api/123/envelope/");
  });
});
