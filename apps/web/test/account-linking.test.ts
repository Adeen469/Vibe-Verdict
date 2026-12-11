import { describe, expect, it } from "vitest";
import worker from "../src/index";
import {
  AuthConflict, AuthUnavailable, buildAuthorizeUrl, completeLogin,
  currentUser, githubTokenFor, type OAuthProvider,
} from "../src/auth";
import type { D1Like } from "../src/store";
import type { Env } from "../src/types";

const ENV: Env = {
  APP_SECRET: "test-app-secret-0123456789abcdef",
  GOOGLE_CLIENT_ID: "g-id", GOOGLE_CLIENT_SECRET: "g-secret",
  GITHUB_CLIENT_ID: "gh-id", GITHUB_CLIENT_SECRET: "gh-secret",
};
let seq = 0;
const uniq = () => `${Date.now()}-${seq++}`;

interface ProfileOpts {
  id: string; email: string | null; emailVerified?: boolean; name?: string;
}
/** Mocked provider login through the real state/PKCE/callback path. */
async function login(provider: OAuthProvider, o: ProfileOpts,
  opts: { linkToUserId?: string; sessionToken?: string; env?: Env } = {}) {
  const env = opts.env ?? ENV;
  const { url, stateCookie } = await buildAuthorizeUrl(
    env, provider, "https://site.example", opts.linkToUserId ?? null);
  const state = new URL(url).searchParams.get("state");
  const fetchImpl = (async (input: string | URL) => {
    const u = String(input);
    if (u.includes("token")) return Response.json({ access_token: `tok-${o.id}` });
    if (u.includes("userinfo"))
      return Response.json({ sub: o.id, email: o.email ?? undefined,
        email_verified: !!o.emailVerified, name: o.name ?? "User" });
    if (u.endsWith("/user"))
      return Response.json({ id: Number(o.id.replace(/\D/g, "")) || 1,
        login: `gh${o.id}`, email: o.email, name: o.name ?? "User" });
    if (u.endsWith("/user/emails"))
      return Response.json(o.email
        ? [{ email: o.email, primary: true, verified: !!o.emailVerified }] : []);
    throw new Error("unexpected " + u);
  }) as typeof fetch;
  const cookies = [stateCookie.split(";")[0],
    ...(opts.sessionToken ? [`vv_session=${opts.sessionToken}`] : [])].join("; ");
  const req = new Request(
    `https://site.example/api/auth/callback/${provider}?code=abc&state=${state}`,
    { headers: { cookie: cookies } });
  return completeLogin(env, req, provider, fetchImpl);
}

describe("account linking (no duplication)", () => {
  it("Google user connects GitHub -> SAME account, token stored, private-repo ready", async () => {
    const tag = uniq();
    const g = await login("google",
      { id: `g-${tag}`, email: `link-${tag}@example.com`, emailVerified: true });
    expect(g.user.providers).toEqual(["google"]);
    const gh = await login("github",
      { id: `9${tag.replace(/\D/g, "")}`, email: `other-${tag}@example.com`,
        emailVerified: true },
      { linkToUserId: g.user.id, sessionToken: g.sessionToken });
    expect(gh.user.id).toBe(g.user.id); // same account, no duplicate
    expect(gh.user.providers.sort()).toEqual(["github", "google"]);
    expect(await githubTokenFor(ENV, gh.user)).toContain("tok-");
    const me = await currentUser(ENV, new Request("https://site.example/api/me",
      { headers: { cookie: `vv_session=${gh.sessionToken}` } }));
    expect(me?.id).toBe(g.user.id);
    expect(me?.providers.sort()).toEqual(["github", "google"]);
  });

  it("verified-email login dedupes into the existing account", async () => {
    const tag = uniq();
    const email = `dedupe-${tag}@example.com`;
    const gh = await login("github",
      { id: `8${tag.replace(/\D/g, "")}`, email, emailVerified: true });
    const g = await login("google",
      { id: `g2-${tag}`, email: email.toUpperCase(), emailVerified: true });
    expect(g.user.id).toBe(gh.user.id);
    expect(g.user.providers.sort()).toEqual(["github", "google"]);
  });

  it("unverified email never auto-merges", async () => {
    const tag = uniq();
    const email = `unv-${tag}@example.com`;
    const gh = await login("github",
      { id: `7${tag.replace(/\D/g, "")}`, email, emailVerified: true });
    const g = await login("google",
      { id: `g3-${tag}`, email, emailVerified: false });
    expect(g.user.id).not.toBe(gh.user.id);
    expect(g.user.providers).toEqual(["google"]);
    // And the reverse: unverified GitHub public email vs verified Google.
    const email2 = `unv2-${tag}@example.com`;
    const g2 = await login("google",
      { id: `g4-${tag}`, email: email2, emailVerified: true });
    const gh2 = await login("github",
      { id: `6${tag.replace(/\D/g, "")}`, email: email2, emailVerified: false });
    expect(gh2.user.id).not.toBe(g2.user.id);
  });

  it("identity already linked to a DIFFERENT account is refused, never stolen", async () => {
    const tag = uniq();
    const a = await login("google",
      { id: `ga-${tag}`, email: `a-${tag}@example.com`, emailVerified: true });
    const bGhId = `5${tag.replace(/\D/g, "")}`;
    const b = await login("github",
      { id: bGhId, email: `b-${tag}@example.com`, emailVerified: true });
    await expect(login("github",
      { id: bGhId, email: `b-${tag}@example.com`, emailVerified: true },
      { linkToUserId: a.user.id, sessionToken: a.sessionToken }))
      .rejects.toBeInstanceOf(AuthConflict);
    // B still owns the identity and can log in normally.
    const bAgain = await login("github",
      { id: bGhId, email: `b-${tag}@example.com`, emailVerified: true });
    expect(bAgain.user.id).toBe(b.user.id);
    expect(a.user.providers).toEqual(["google"]);
  });

  it("connect endpoint requires login; logged-in user gets authorize redirect", async () => {
    const tag = uniq();
    const anon = await worker.fetch(
      new Request("https://site.example/api/auth/connect/github"), ENV);
    expect(anon.status).toBe(401);
    const g = await login("google",
      { id: `gc-${tag}`, email: `c-${tag}@example.com`, emailVerified: true });
    const res = await worker.fetch(new Request(
      "https://site.example/api/auth/connect/github",
      { headers: { cookie: `vv_session=${g.sessionToken}` } }), ENV);
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toContain("github.com/login/oauth/authorize");
    const me = await (await worker.fetch(new Request("https://site.example/api/me",
      { headers: { cookie: `vv_session=${g.sessionToken}` } }), ENV)).json() as
      { user: { providers: string[]; githubConnected: boolean } };
    expect(me.user.providers).toEqual(["google"]);
    expect(me.user.githubConnected).toBe(false);
  });

  it("migration 0003 missing: login disabled+reason, public paths still work", async () => {
    const missingDb: D1Like = { prepare: () => ({ bind: () => ({
      run: async () => { throw new Error("no such table: user_identities"); },
      first: async () => { throw new Error("no such table: user_identities"); },
      all: async () => { throw new Error("no such table: user_identities"); },
    }) }) };
    const env: Env = { ...ENV, DB: missingDb };
    const tag = uniq();
    await expect(login("google",
      { id: `gm-${tag}`, email: `m-${tag}@example.com`, emailVerified: true },
      { env })).rejects.toBeInstanceOf(AuthUnavailable);
    await expect(login("google",
      { id: `gm2-${tag}`, email: `m2-${tag}@example.com`, emailVerified: true },
      { env })).rejects.toThrow(/Login coming soon/);
    const health = await worker.fetch(
      new Request("https://site.example/api/health"), env);
    expect(health.status).toBe(200);
    // Website audit removed (pivot): 410, not a crash/401/validation error.
    const audit = await worker.fetch(new Request("https://site.example/api/audit", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "repo", target: "!!" }),
    }), env);
    expect(audit.status).toBe(410);
    expect(((await audit.json()) as { reason: string }).reason)
      .toContain("vibe-agent audit owner/repo");
  });
});
