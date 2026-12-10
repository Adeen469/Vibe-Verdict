import { describe, expect, it } from "vitest";
import worker from "../src/index";
import {
  EmailNotVerified, InvalidCredentials, buildAuthorizeUrl, completeLogin,
  forgotPassword, loginEmail, resetPassword, setPasswordForUser, signupEmail,
  verifyEmailToken, type Mailer,
} from "../src/auth";
import { hashPassword, verifyPassword } from "../src/crypto-util";
import type { Env } from "../src/types";

const ENV: Env = {
  APP_SECRET: "test-app-secret-0123456789abcdef",
  GOOGLE_CLIENT_ID: "g-id", GOOGLE_CLIENT_SECRET: "g-secret",
  GITHUB_CLIENT_ID: "gh-id", GITHUB_CLIENT_SECRET: "gh-secret",
  GMAIL_USER: "vibe-verdict@example.com", GMAIL_APP_PASSWORD: "app-password",
};
let seq = 0;
const uniq = () => `${Date.now()}-${seq++}`;
const PW = "correct horse battery staple";

function captureMailer() {
  const sent: { to: string; subject: string; text: string }[] = [];
  const mailer: Mailer = async (to, subject, text) => {
    sent.push({ to, subject, text });
    return { ok: true };
  };
  const token = () => {
    const m = sent[sent.length - 1]?.text.match(/Token=([0-9a-f]{64})/);
    if (!m) throw new Error("no token in mail: " + JSON.stringify(sent));
    return m[1];
  };
  return { sent, mailer, token };
}
async function signupVerified(email: string, password = PW) {
  const cap = captureMailer();
  await signupEmail(ENV, "https://site.example", email, password, cap.mailer);
  expect(await verifyEmailToken(ENV, cap.token())).toBe(true);
  return cap;
}
async function googleLogin(id: string, email: string, emailVerified = true) {
  const { url, stateCookie } = await buildAuthorizeUrl(
    ENV, "google", "https://site.example");
  const state = new URL(url).searchParams.get("state");
  const fetchImpl = (async (input: string | URL) => {
    const u = String(input);
    if (u.includes("token")) return Response.json({ access_token: "tok" });
    return Response.json({ sub: id, email, email_verified: emailVerified, name: "User" });
  }) as typeof fetch;
  return completeLogin(ENV, new Request(
    `https://site.example/api/auth/callback/google?code=abc&state=${state}`,
    { headers: { cookie: stateCookie.split(";")[0] } }), "google", fetchImpl);
}

describe("password hashing", () => {
  it("PBKDF2 hash verifies, wrong password fails, salts differ", async () => {
    const h1 = await hashPassword(PW);
    const h2 = await hashPassword(PW);
    expect(h1).toMatch(/^pbkdf2-sha256\$100000\$/);
    expect(h1).not.toBe(h2);
    expect(await verifyPassword(PW, h1)).toBe(true);
    expect(await verifyPassword("wrong password here", h1)).toBe(false);
    expect(await verifyPassword(PW, "garbage")).toBe(false);
  });
});

describe("email-password auth", () => {
  it("signup -> unverified cannot login -> verify -> login; wrong password generic", async () => {
    const email = `e1-${uniq()}@example.com`;
    const cap = captureMailer();
    await signupEmail(ENV, "https://site.example", email, PW, cap.mailer);
    await expect(loginEmail(ENV, email, PW)).rejects.toBeInstanceOf(EmailNotVerified);
    expect(await verifyEmailToken(ENV, cap.token())).toBe(true);
    expect(await verifyEmailToken(ENV, cap.token())).toBe(false); // one-time
    const { user, sessionToken } = await loginEmail(ENV, email, PW);
    expect(user.providers).toEqual(["email"]);
    expect(sessionToken).toMatch(/^[0-9a-f]{64}$/);
    await expect(loginEmail(ENV, email, "wrong password here"))
      .rejects.toBeInstanceOf(InvalidCredentials);
  });

  it("no enumeration: unknown email = wrong password; signup/forgot generic", async () => {
    const email = `e2-${uniq()}@example.com`;
    await signupVerified(email);
    const post = (path: string, body: unknown) => worker.fetch(new Request(
      `https://site.example${path}`, { method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body) }), ENV);
    const wrong = await post("/api/auth/login", { email, password: "wrong password here" });
    const unknown = await post("/api/auth/login",
      { email: `nope-${uniq()}@example.com`, password: "wrong password here" });
    expect(wrong.status).toBe(unknown.status);
    expect(await wrong.json()).toEqual(await unknown.json());
    // Signup with existing email: same generic message, password unchanged.
    const cap = captureMailer();
    await signupEmail(ENV, "https://site.example", email,
      "attacker chosen password", cap.mailer);
    expect(cap.sent).toHaveLength(0);
    await expect(loginEmail(ENV, email, "attacker chosen password"))
      .rejects.toBeInstanceOf(InvalidCredentials);
    expect((await loginEmail(ENV, email, PW)).user.email).toBe(email);
    // Forgot for unknown email sends nothing, same outward behaviour.
    const cap2 = captureMailer();
    await forgotPassword(ENV, "https://site.example",
      `ghost-${uniq()}@example.com`, cap2.mailer);
    expect(cap2.sent).toHaveLength(0);
  });

  it("reset token: one-time, expires, invalidates sessions", async () => {
    const email = `e3-${uniq()}@example.com`;
    await signupVerified(email);
    const { sessionToken } = await loginEmail(ENV, email, PW);
    const cap = captureMailer();
    await forgotPassword(ENV, "https://site.example", email, cap.mailer);
    const token = cap.token();
    expect(await resetPassword(ENV, token, "brand new passphrase 1",
      Date.now() + 2 * 3600_000)).toBe(false); // expired (1h TTL)
    const cap2 = captureMailer();
    await forgotPassword(ENV, "https://site.example", email, cap2.mailer);
    expect(await resetPassword(ENV, cap2.token(), "brand new passphrase 1")).toBe(true);
    expect(await resetPassword(ENV, cap2.token(), "another passphrase 22")).toBe(false);
    await expect(loginEmail(ENV, email, PW)).rejects.toBeInstanceOf(InvalidCredentials);
    expect((await loginEmail(ENV, email, "brand new passphrase 1")).user.email).toBe(email);
    const me = await worker.fetch(new Request("https://site.example/api/me",
      { headers: { cookie: `vv_session=${sessionToken}` } }), ENV);
    expect(((await me.json()) as { user: unknown }).user).toBeNull();
  });

  it("verified email account + Google verified same email = SAME account", async () => {
    const tag = uniq();
    const email = `e4-${tag}@example.com`;
    await signupVerified(email);
    const emailUser = (await loginEmail(ENV, email, PW)).user;
    const g = await googleLogin(`g-${tag}`, email);
    expect(g.user.id).toBe(emailUser.id);
    expect(g.user.providers.sort()).toEqual(["email", "google"]);
  });

  it("unverified signup cannot capture a verified Google account", async () => {
    const tag = uniq();
    const email = `e5-${tag}@example.com`;
    const cap = captureMailer();
    await signupEmail(ENV, "https://site.example", email, PW, cap.mailer);
    const g = await googleLogin(`g5-${tag}`, email);
    expect(g.user.providers).toEqual(["google"]); // not merged into signup
    // After verifying, email login is its own account (no silent merge).
    expect(await verifyEmailToken(ENV, cap.token())).toBe(true);
    const emailUser = (await loginEmail(ENV, email, PW)).user;
    expect(emailUser.id).not.toBe(g.user.id);
  });

  it("OAuth user sets password, then email login lands on SAME account", async () => {
    const tag = uniq();
    const email = `e6-${tag}@example.com`;
    const g = await googleLogin(`g6-${tag}`, email);
    const r = await setPasswordForUser(ENV, "https://site.example", g.user, PW);
    expect(r.verificationRequired).toBe(false); // Google already verified it
    const emailLogin = await loginEmail(ENV, email, PW);
    expect(emailLogin.user.id).toBe(g.user.id);
    expect(emailLogin.user.providers.sort()).toEqual(["email", "google"]);
    // Changing password requires the current one.
    await expect(setPasswordForUser(ENV, "https://site.example", g.user,
      "changed passphrase 99", "not the current pw"))
      .rejects.toBeInstanceOf(InvalidCredentials);
  });

  it("disabled without Gmail/APP_SECRET: generic coming soon, no secret names", async () => {
    const res = await worker.fetch(new Request("https://site.example/api/auth/login", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "a@example.com", password: PW }),
    }), {});
    expect(res.status).toBe(503);
    const body = await res.text();
    expect(body).toContain("Login coming soon.");
    expect(body).not.toMatch(/APP_SECRET|GMAIL|docs\//);
    const cfg = await (await worker.fetch(
      new Request("https://site.example/api/config"), ENV)).json() as
      { auth: { emailPassword: boolean } };
    expect(cfg.auth.emailPassword).toBe(true);
  });
});

describe("authorization ownership", () => {
  it("job owned by user A is invisible to user B; A's agent claims it, B's cannot", async () => {
    const tag = uniq();
    await signupVerified(`own-a-${tag}@example.com`);
    await signupVerified(`own-b-${tag}@example.com`);
    const a = await loginEmail(ENV, `own-a-${tag}@example.com`, PW);
    const b = await loginEmail(ENV, `own-b-${tag}@example.com`, PW);
    const created = await worker.fetch(new Request("https://site.example/api/jobs", {
      method: "POST",
      headers: { "content-type": "application/json",
        cookie: `vv_session=${a.sessionToken}` },
      body: JSON.stringify({ kind: "repo", target: "Adeen469/Vibe-Verdict" }),
    }), ENV);
    expect(created.status).toBe(202);
    const { id } = await created.json() as { id: string };
    const asB = await worker.fetch(new Request(`https://site.example/api/jobs/${id}`,
      { headers: { cookie: `vv_session=${b.sessionToken}` } }), ENV);
    expect(asB.status).toBe(404);
    const asA = await worker.fetch(new Request(`https://site.example/api/jobs/${id}`,
      { headers: { cookie: `vv_session=${a.sessionToken}` } }), ENV);
    expect(asA.status).toBe(200);
    // Pair an agent as B: it must not claim A's job.
    const pairAs = async (token: string) => {
      const codeRes = await worker.fetch(new Request(
        "https://site.example/api/agent/pair/code", { method: "POST",
          headers: { cookie: `vv_session=${token}` } }), ENV);
      const { code } = await codeRes.json() as { code: string };
      const claim = await worker.fetch(new Request(
        "https://site.example/api/agent/pair/claim", { method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ code }) }), ENV);
      return (await claim.json() as { token: string }).token;
    };
    const agentB = await pairAs(b.sessionToken);
    const claimB = await worker.fetch(new Request(
      "https://site.example/api/agent/jobs/claim", { method: "POST",
        headers: { authorization: `Bearer ${agentB}` } }), ENV);
    const claimedB = await claimB.json() as { job: { id: string } | null };
    expect(claimedB.job?.id).not.toBe(id);
    const agentA = await pairAs(a.sessionToken);
    const claimA = await worker.fetch(new Request(
      "https://site.example/api/agent/jobs/claim", { method: "POST",
        headers: { authorization: `Bearer ${agentA}` } }), ENV);
    const claimedA = await claimA.json() as { job: { id: string } | null };
    expect(claimedA.job?.id).toBe(id);
  });
});
