import { describe, expect, it } from "vitest";
// @ts-ignore - node types not installed
import { readFileSync } from "node:fs";
// @ts-ignore - node types not installed
import { dirname, join } from "node:path";
// @ts-ignore - node types not installed
import { fileURLToPath } from "node:url";
const webRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
import worker from "../src/index";
import {
  authorizeDeviceCodeFor, issueDeviceCodeFor,
  normalizeUserCode, pollDeviceTokenFor,
} from "../src/device-auth";
import {
  buildAuthorizeUrl, completeLogin, loginEmail, signupEmail, verifyEmailToken, type Mailer,
} from "../src/auth";
import type { Env } from "../src/types";
import type { D1Like } from "../src/store";

const ENV: Env = {
  APP_SECRET: "test-app-secret-0123456789abcdef",
  GOOGLE_CLIENT_ID: "g-id", GOOGLE_CLIENT_SECRET: "g-secret",
  GITHUB_CLIENT_ID: "gh-id", GITHUB_CLIENT_SECRET: "gh-secret",
  GMAIL_USER: "vibe-verdict@example.com", GMAIL_APP_PASSWORD: "app-password",
};
let seq = 0;
let ipSeq = 0;
const uniq = () => `${Date.now()}-${seq++}`;
const PW = "correct horse battery staple";
// Fresh IP per call: device-code state (5 pending/IP) is shared in-memory
// within this file, so tests must not share an address.
const ip = () => `10.20.${Math.floor(ipSeq / 250) + 1}.${(ipSeq++ % 250) + 1}`;

function captureMailer() {
  const sent: { to: string; subject: string; text: string }[] = [];
  const mailer: Mailer = async (to, subject, text) => {
    sent.push({ to, subject, text });
    return { ok: true };
  };
  const token = () => {
    const m = sent[sent.length - 1]?.text.match(/Token=([0-9a-f]{64})/);
    if (!m) throw new Error("no token in mail");
    return m[1];
  };
  return { sent, mailer, token };
}
async function loginAsEmail(email: string) {
  const cap = captureMailer();
  await signupEmail(ENV, "https://site.example", email, PW, cap.mailer);
  expect(await verifyEmailToken(ENV, cap.token())).toBe(true);
  return loginEmail(ENV, email, PW); // { user, sessionToken }
}
async function loginAsGithub(tag: string) {
  const { url, stateCookie } = await buildAuthorizeUrl(ENV, "github", "https://site.example");
  const state = new URL(url).searchParams.get("state");
  const fetchImpl = (async (input: string | URL) => {
    const u = String(input);
    if (u.includes("access_token")) return Response.json({ access_token: "gho_testtoken123" });
    if (u.endsWith("/user")) return Response.json({ id: 4242 + seq, login: `gh-${tag}`, email: null, name: "Gh User" });
    if (u.endsWith("/user/emails")) return Response.json([{ email: `gh-${tag}@example.com`, primary: true, verified: true }]);
    throw new Error("unexpected " + u);
  }) as typeof fetch;
  return completeLogin(ENV, new Request(
    `https://site.example/api/auth/callback/github?code=abc&state=${state}`,
    { headers: { cookie: stateCookie.split(";")[0] } }), "github", fetchImpl);
}
const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  worker.fetch(new Request(`https://site.example${path}`, { method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body) }), ENV);
const get = (path: string, headers: Record<string, string> = {}) =>
  worker.fetch(new Request(`https://site.example${path}`, { headers }), ENV);

describe("landing (pivot)", () => {
  it("has splash + download without login, no audit forms, lighter cream", async () => {
    const html = readFileSync(join(webRoot, "public/index.html"), "utf8");
    expect(html).toContain('id="splash"');
    expect(html).toContain("Vibe Verdict");
    expect(html).toContain("Audit before you launch");
    expect(html).toContain('href="/logo.svg?v=4#mark"');
    expect(html).not.toContain('id="audit-form"');
    expect(html).not.toContain('id="sandbox-form"');
    const css = readFileSync(join(webRoot, "public/styles.css"), "utf8");
    expect(css).toContain("--bg:#fdfcf7");
    expect(css).toContain("--card:#fffefb");
    expect(css).not.toContain("--bg:#fcf9f0");
    expect(css).toContain(".splash");
    expect(css).toContain("prefers-reduced-motion");
    const dl = await get("/downloads/vibe-agent.zip");
    expect(dl.status).toBe(200);
    expect(dl.headers.get("content-type")).toBe("application/zip");
  });
});

describe("device code issuance", () => {
  it("returns device_code + typeable user_code + verification URIs, 10 min / 5s", async () => {
    const r = await post("/api/auth/device/code", {}, { "cf-connecting-ip": ip() });
    expect(r.status).toBe(200);
    const d = await r.json() as Record<string, unknown>;
    expect(d.device_code).toMatch(/^[0-9a-f]{64}$/);
    expect(d.user_code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    expect(d.verification_uri).toBe("https://site.example/authorize/device");
    expect(d.verification_uri_complete).toBe(
      `https://site.example/authorize/device?user_code=${d.user_code}`);
    expect(d.expires_in).toBe(600);
    expect(d.interval).toBe(5);
    expect(d.device_code).not.toBe(d.user_code);
    const r2 = await post("/api/auth/device/code", {}, { "cf-connecting-ip": ip() });
    const d2 = await r2.json() as Record<string, unknown>;
    expect(d2.device_code).not.toBe(d.device_code);
    expect(d2.user_code).not.toBe(d.user_code);
  });

  it("max 5 pending codes per IP, then 429", async () => {
    const oneIp = ip();
    for (let i = 0; i < 5; i++)
      expect((await post("/api/auth/device/code", {}, { "cf-connecting-ip": oneIp })).status).toBe(200);
    expect((await post("/api/auth/device/code", {}, { "cf-connecting-ip": oneIp })).status).toBe(429);
  });

  it("D1 insert stores only hashes, never the plaintext codes", async () => {
    const bound: unknown[] = [];
    const db: D1Like = { prepare: () => ({ bind: (...v: unknown[]) => {
      bound.push(...v);
      return { run: async () => ({}),
        first: async () => null, all: async () => ({ results: [] }) };
    } }) };
    const d = await issueDeviceCodeFor({ DB: db } as Env,
      "https://site.example", ip());
    expect(bound.length).toBeGreaterThan(0);
    expect(bound).not.toContain(d.device_code);
    expect(bound).not.toContain(d.user_code);
    // The stored code hashes are 64-hex, not the codes themselves.
    expect(bound.filter((v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v as string)).length)
      .toBeGreaterThanOrEqual(2);
  });
});

describe("device authorize page", () => {
  it("GET /authorize/device serves the authorize page", async () => {
    const r = await get("/authorize/device?user_code=ABCD-2345");
    expect(r.status).toBe(200);
    expect(r.headers.get("content-type")).toContain("text/html");
    const html = await r.text();
    expect(html).toContain("Authorize this device");
    expect(html).toContain('id="device-authorize-form"');
    expect(html).toContain('src="/device-authorize.js');
    expect(html).toContain("Log in with Google");
    expect(html).toContain("Log in with GitHub");
  });
});

describe("device flow end-to-end (HTTP)", () => {
  it("pending -> authorize (login required, wrong code rejected) -> token -> single-use", async () => {
    const ipA = ip();
    const issued = await (await post("/api/auth/device/code", {},
      { "cf-connecting-ip": ipA })).json() as
      { device_code: string; user_code: string };
    // Poll before authorize: pending.
    const pending = await post("/api/auth/device/token",
      { device_code: issued.device_code, grant_type: "device_code" },
      { "cf-connecting-ip": ip() });
    expect(pending.status).toBe(400);
    expect(((await pending.json()) as { error: string }).error)
      .toBe("authorization_pending");
    // Authorize needs login.
    expect((await post("/api/auth/device/authorize", { user_code: issued.user_code },
      { "cf-connecting-ip": ip() })).status).toBe(401);
    const { user, sessionToken } = await loginAsEmail(`dev-${uniq()}@example.com`);
    const cookie = { cookie: `vv_session=${sessionToken}` };
    // Wrong code rejected.
    expect((await post("/api/auth/device/authorize", { user_code: "ZZZZ-9999" },
      { "cf-connecting-ip": ip(), ...cookie })).status).toBe(400);
    // Correct code authorizes.
    const ok = await post("/api/auth/device/authorize", { user_code: issued.user_code },
      { "cf-connecting-ip": ip(), ...cookie });
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as { ok: boolean }).ok).toBe(true);
    // Same code again: already used.
    expect((await post("/api/auth/device/authorize", { user_code: issued.user_code },
      { "cf-connecting-ip": ip(), ...cookie })).status).toBe(400);
    // Token exchange (first poll after authorize was >5s ago in wall time?
    // No — the earlier pending poll set lastPolledAt, but the authorization
    // branch is checked first, so this succeeds immediately).
    const tok = await post("/api/auth/device/token",
      { device_code: issued.device_code, grant_type: "device_code" },
      { "cf-connecting-ip": ip() });
    expect(tok.status).toBe(200);
    const tokBody = await tok.json() as { agent_token: string; token_type: string };
    expect(tokBody.agent_token).toMatch(/^[0-9a-f]{64}$/);
    expect(tokBody.token_type).toBe("Bearer");
    expect(JSON.stringify(tokBody)).not.toContain(issued.device_code);
    // Agent token works with whoami, and the device code is single-use.
    expect((await get("/api/agent/whoami",
      { authorization: `Bearer ${tokBody.agent_token}` })).status).toBe(200);
    const again = await post("/api/auth/device/token",
      { device_code: issued.device_code, grant_type: "device_code" },
      { "cf-connecting-ip": ip() });
    expect(((await again.json()) as { error: string }).error).toBe("invalid_grant");
    expect(user.id).toBeTruthy();
  });

  it("unknown/wrong device code -> invalid_grant; bad grant_type rejected", async () => {
    const bad = await post("/api/auth/device/token",
      { device_code: "0".repeat(64), grant_type: "device_code" },
      { "cf-connecting-ip": ip() });
    expect(((await bad.json()) as { error: string }).error).toBe("invalid_grant");
    const badGrant = await post("/api/auth/device/token",
      { device_code: "0".repeat(64), grant_type: "refresh_token" },
      { "cf-connecting-ip": ip() });
    expect(((await badGrant.json()) as { error: string }).error).toBe("invalid_grant");
  });
});

describe("agent whoami identity + logout (revoke)", () => {
  async function deviceTokenFor(tag: string) {
    const { user, sessionToken } = await loginAsGithub(tag);
    const cookie = { cookie: `vv_session=${sessionToken}` };
    const issued = await (await post("/api/auth/device/code", {},
      { "cf-connecting-ip": ip() })).json() as { device_code: string; user_code: string };
    expect((await post("/api/auth/device/authorize", { user_code: issued.user_code },
      { "cf-connecting-ip": ip(), ...cookie })).status).toBe(200);
    const tok = await (await post("/api/auth/device/token",
      { device_code: issued.device_code, grant_type: "device_code" },
      { "cf-connecting-ip": ip() })).json() as { agent_token: string };
    return { user, token: tok.agent_token };
  }

  it("whoami returns the linked user (name + email) for a valid agent token", async () => {
    const { user, token } = await deviceTokenFor(uniq());
    const r = await get("/api/agent/whoami", { authorization: `Bearer ${token}` });
    expect(r.status).toBe(200);
    const body = await r.json() as { ok: boolean; agent: boolean; user?: { name: string; email: string } };
    expect(body.ok).toBe(true);
    expect(body.user?.name).toBe("Gh User");
    expect(body.user?.email).toBe(user.email);
  });

  it("logout revokes the token: whoami + github-token + second logout all fail after", async () => {
    const { token } = await deviceTokenFor(uniq());
    const auth = { authorization: `Bearer ${token}` };
    expect((await get("/api/agent/whoami", auth)).status).toBe(200);
    const out = await post("/api/agent/logout", {}, auth);
    expect(out.status).toBe(200);
    expect(((await out.json()) as { ok: boolean }).ok).toBe(true);
    expect((await get("/api/agent/whoami", auth)).status).toBe(401);
    expect((await get("/api/agent/github-token", auth)).status).toBe(401);
    expect((await post("/api/agent/logout", {}, auth)).status).toBe(401);
  });

  it("logout without a token is 401; unknown token is 401", async () => {
    expect((await post("/api/agent/logout", {})).status).toBe(401);
    expect((await post("/api/agent/logout", {},
      { authorization: "Bearer " + "0".repeat(64) })).status).toBe(401);
  });
});

describe("device flow timing (unit, fake now)", () => {
  it("slow_down when polling too fast, expiry, single-use", async () => {
    const t0 = Date.now();
    const ipU = ip();
    const d = await issueDeviceCodeFor({} as Env, "https://site.example", ipU, t0);
    expect(await pollDeviceTokenFor({} as Env, d.device_code, t0))
      .toEqual({ status: "pending" });
    expect(await pollDeviceTokenFor({} as Env, d.device_code, t0 + 1000))
      .toEqual({ status: "slow_down" });
    expect(await pollDeviceTokenFor({} as Env, d.device_code, t0 + 5000))
      .toEqual({ status: "pending" });
    const { user, sessionToken } = await loginAsEmail(`u-${uniq()}@example.com`);
    expect(sessionToken).toBeTruthy();
    expect(await authorizeDeviceCodeFor({} as Env, d.user_code.toLowerCase(), user.id, t0 + 6000))
      .toBe(true);
    const auth = await pollDeviceTokenFor({} as Env, d.device_code, t0 + 11000);
    expect(auth.status).toBe("authorized");
    if (auth.status === "authorized") expect(auth.userId).toBe(user.id);
    expect(await pollDeviceTokenFor({} as Env, d.device_code, t0 + 12000))
      .toEqual({ status: "invalid" });
  });

  it("expired codes cannot authorize or exchange", async () => {
    const t0 = Date.now();
    const d = await issueDeviceCodeFor({} as Env, "https://site.example", ip(), t0);
    const { user } = await loginAsEmail(`exp-${uniq()}@example.com`);
    expect(await authorizeDeviceCodeFor({} as Env, d.user_code, user.id, t0 + 11 * 60_000))
      .toBe(false);
    expect(await pollDeviceTokenFor({} as Env, d.device_code, t0 + 11 * 60_000))
      .toEqual({ status: "invalid" });
  });

  it("user code normalization: lowercase/dashless ok, ambiguous chars rejected", () => {
    expect(normalizeUserCode("abcd-2345")).toBe("ABCD-2345");
    expect(normalizeUserCode("abcd2345")).toBe("ABCD-2345");
    expect(normalizeUserCode("ABCD-0123")).toBeNull(); // 0/1 not in alphabet
    expect(normalizeUserCode("ABCD-OIL0")).toBeNull();
    expect(normalizeUserCode("short")).toBeNull();
    expect(normalizeUserCode(123)).toBeNull();
  });
});

describe("GET /api/agent/github-token", () => {
  it("401 without agent token", async () => {
    expect((await get("/api/agent/github-token")).status).toBe(401);
    expect((await get("/api/agent/github-token",
      { authorization: "Bearer " + "0".repeat(64) })).status).toBe(401);
  });

  it("404 when the token owner has no linked GitHub", async () => {
    const { sessionToken } = await loginAsEmail(`nogh-${uniq()}@example.com`);
    const cookie = { cookie: `vv_session=${sessionToken}` };
    const issued = await (await post("/api/auth/device/code", {},
      { "cf-connecting-ip": ip() })).json() as { device_code: string; user_code: string };
    expect((await post("/api/auth/device/authorize", { user_code: issued.user_code },
      { "cf-connecting-ip": ip(), ...cookie })).status).toBe(200);
    const tok = await (await post("/api/auth/device/token",
      { device_code: issued.device_code, grant_type: "device_code" },
      { "cf-connecting-ip": ip() })).json() as { agent_token: string };
    const r = await get("/api/agent/github-token",
      { authorization: `Bearer ${tok.agent_token}`, "cf-connecting-ip": ip() });
    expect(r.status).toBe(404);
    expect(((await r.json()) as { error: string }).error).toBe("No GitHub account linked");
  });

  it("200 with the linked GitHub token for the agent", async () => {
    const tag = uniq();
    const { user, sessionToken } = await loginAsGithub(tag);
    expect(user.id).toBeTruthy();
    const cookie = { cookie: `vv_session=${sessionToken}` };
    const issued = await (await post("/api/auth/device/code", {},
      { "cf-connecting-ip": ip() })).json() as { device_code: string; user_code: string };
    expect((await post("/api/auth/device/authorize", { user_code: issued.user_code },
      { "cf-connecting-ip": ip(), ...cookie })).status).toBe(200);
    const tok = await (await post("/api/auth/device/token",
      { device_code: issued.device_code, grant_type: "device_code" },
      { "cf-connecting-ip": ip() })).json() as { agent_token: string };
    const r = await get("/api/agent/github-token",
      { authorization: `Bearer ${tok.agent_token}`, "cf-connecting-ip": ip() });
    expect(r.status).toBe(200);
    expect(((await r.json()) as { token: string }).token).toBe("gho_testtoken123");
  });
});

describe("device flow against D1 schema (migration 0005, faithful mock)", () => {
  // Regression: d1Issue's INSERT had 6 placeholders but only 5 binds
  // (user_id missing), so real D1 rejected every issue with 502 after
  // migration 0005 was applied. The old mock accepted any bind count.
  // This mock enforces placeholder/bind parity like D1 does and keeps
  // real rows for device_codes / device_authorizations.
  function d1Mock() {
    type Row = Record<string, unknown>;
    const codes = new Map<string, Row>();
    const auths = new Map<string, Row>();
    const db = {
      prepare: (sql: string) => ({
        bind: (...v: unknown[]) => {
          const want = (sql.match(/\?/g) ?? []).length;
          if (v.length !== want)
            throw new Error(
              `D1_ERROR: Wrong number of parameter bindings for SQL query. Expected ${want}, got ${v.length}.`);
          const run = async () => {
            if (sql.startsWith("DELETE FROM device_codes WHERE expires_at<")) {
              for (const [k, r] of codes)
                if (String(r.expires_at) < String(v[0])) codes.delete(k);
            } else if (sql.startsWith("INSERT INTO device_codes")) {
              const [dh, uh, ih, exp, created] = v as string[];
              if (codes.has(dh)) throw new Error("D1_ERROR: UNIQUE constraint failed: device_codes.device_code_hash");
              for (const r of codes.values())
                if (r.user_code_hash === uh)
                  throw new Error("D1_ERROR: UNIQUE constraint failed: device_codes.user_code_hash");
              codes.set(dh, { device_code_hash: dh, user_code_hash: uh, ip_hash: ih,
                user_id: null, authorized: 0, expires_at: exp,
                last_polled_at: null, polls: 0, created_at: created });
            } else if (sql.startsWith("DELETE FROM device_codes WHERE device_code_hash=?")) {
              codes.delete(String(v[0]));
            } else if (sql.startsWith("INSERT INTO device_authorizations")) {
              const [dh, uid, at, exp] = v as string[];
              auths.set(dh, { device_code_hash: dh, user_id: uid,
                authorized_at: at, expires_at: exp });
            } else if (sql.startsWith("DELETE FROM device_authorizations")) {
              auths.delete(String(v[0]));
            } else if (sql.startsWith("UPDATE device_codes SET last_polled_at")) {
              const r = codes.get(String(v[2]));
              if (r) { r.last_polled_at = v[0]; r.polls = v[1]; }
            } else throw new Error("mock: unexpected run SQL: " + sql);
            return {};
          };
          const first = async () => {
            if (sql.includes("COUNT(*)")) {
              let n = 0;
              for (const r of codes.values())
                if (r.ip_hash === v[0] && String(r.expires_at) > String(v[1])) n++;
              return { n };
            }
            if (sql.includes("FROM device_codes") && sql.includes("user_code_hash=?")) {
              for (const r of codes.values())
                if (r.user_code_hash === v[0] && r.authorized === 0 &&
                    String(r.expires_at) > String(v[1]))
                  return { device_code_hash: r.device_code_hash, expires_at: r.expires_at };
              return null;
            }
            if (sql.includes("FROM device_authorizations")) {
              const r = auths.get(String(v[0]));
              return r ? { user_id: r.user_id, expires_at: r.expires_at } : null;
            }
            if (sql.includes("FROM device_codes WHERE device_code_hash=?")) {
              const r = codes.get(String(v[0]));
              return r ? { expires_at: r.expires_at,
                last_polled_at: r.last_polled_at, polls: r.polls } : null;
            }
            throw new Error("mock: unexpected first SQL: " + sql);
          };
          return { run, first, all: async () => ({ results: [] }) };
        },
      }),
    };
    return { db: db as unknown as D1Like, codes, auths };
  }

  it("issue -> pending -> authorize -> authorized -> single-use, all on D1 rows", async () => {
    const { db, codes, auths } = d1Mock();
    const env = { DB: db } as Env;
    const t0 = Date.now();
    const d = await issueDeviceCodeFor(env, "https://site.example", ip(), t0);
    expect(d.user_code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    expect(codes.size).toBe(1); // row actually landed in D1, not memory
    const row = [...codes.values()][0];
    expect(row.user_id).toBeNull();
    expect(row.authorized).toBe(0);
    expect(JSON.stringify(row)).not.toContain(d.device_code);
    expect(JSON.stringify(row)).not.toContain(d.user_code);
    expect(await pollDeviceTokenFor(env, d.device_code, t0))
      .toEqual({ status: "pending" });
    expect(await authorizeDeviceCodeFor(env, d.user_code, "user-1", t0 + 6000))
      .toBe(true);
    expect(codes.size).toBe(0);
    expect(auths.size).toBe(1);
    expect(await pollDeviceTokenFor(env, d.device_code, t0 + 11000))
      .toEqual({ status: "authorized", userId: "user-1" });
    expect(auths.size).toBe(0);
    expect(await pollDeviceTokenFor(env, d.device_code, t0 + 12000))
      .toEqual({ status: "invalid" });
  });

  it("wrong user code on D1 path is rejected, pending cap counts D1 rows", async () => {
    const { db } = d1Mock();
    const env = { DB: db } as Env;
    const t0 = Date.now();
    const oneIp = ip();
    for (let i = 0; i < 5; i++)
      await issueDeviceCodeFor(env, "https://site.example", oneIp, t0);
    await expect(issueDeviceCodeFor(env, "https://site.example", oneIp, t0))
      .rejects.toThrow(/Too many pending/);
    expect(await authorizeDeviceCodeFor(env, "ZZZZ-9999", "user-1", t0))
      .toBe(false);
  });
});
