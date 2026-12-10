// Phase 6 auth: Google + GitHub OAuth (authorization code + PKCE + state),
// D1 users/sessions (migration 0002), secure HttpOnly session cookie.
//
// Activation model (Bilal, budget 0): everything is DISABLED with a clear
// reason until the secrets are added (docs/SECRETS.md). Public audit keeps
// working until AUTH_REQUIRED=true is set — that one switch makes
// registration compulsory. If the DB binding exists but migration 0002 has
// not been applied yet, auth reports unavailable + reason instead of
// crashing. Without a DB binding (local dev/tests) an in-memory store is
// used. Tokens/secrets are never logged or returned to the client; the
// GitHub OAuth token is stored AES-GCM-encrypted (APP_SECRET) so private
// repos can be audited, and is only decrypted server-side per audit.
//
// GitHub OAuth App (not GitHub App): simpler setup for Bilal (one callback
// URL, client id/secret), and the `repo` scope is what private-repo read
// needs. Trade-off: broader scope than a GitHub App's per-repo install;
// documented in docs/SECRETS.md so users see it on the consent screen.
import {
  base64url, decryptSecret, encryptSecret, fromBase64url, hmacHex,
  pkcePair, randomHex, sha256Hex, timingSafeEqual,
} from "./crypto-util";
import type { D1Like } from "./store";
import type { Env } from "./types";

export type Provider = "google" | "github";
export interface User {
  id: string; provider: Provider; providerId: string;
  email: string | null; name: string | null;
  githubTokenEnc: string | null; createdAt: string;
}
export const SESSION_COOKIE = "vv_session";
export const STATE_COOKIE = "vv_oauth_state";
export const SESSION_TTL_MS = 30 * 24 * 3600_000;

export interface AuthConfig {
  google: boolean; github: boolean; required: boolean;
  /** Why auth (or a provider) is unavailable; null when fully configured. */
  reason: string | null;
}
export function authConfig(env: Env): AuthConfig {
  const required = env.AUTH_REQUIRED === "true";
  const missing: string[] = [];
  if (!env.APP_SECRET) missing.push("APP_SECRET");
  const google = !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET && env.APP_SECRET);
  const github = !!(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET && env.APP_SECRET);
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET)
    missing.push("GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET");
  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET)
    missing.push("GITHUB_CLIENT_ID/GITHUB_CLIENT_SECRET");
  return {
    google, github, required,
    reason: google && github ? null
      : `Login is not configured yet (missing secrets: ${missing.join(", ")}). See docs/SECRETS.md.`,
  };
}
export const providerEnabled = (env: Env, p: Provider) => authConfig(env)[p];

// --- user/session store ----------------------------------------------------
export interface AuthStore {
  upsertUser(u: Omit<User, "id" | "createdAt">): Promise<User>;
  createSession(userId: string, tokenHash: string, expiresAt: string): Promise<void>;
  userForSession(tokenHash: string, nowIso: string): Promise<User | null>;
  deleteSession(tokenHash: string): Promise<void>;
}
export class AuthUnavailable extends Error {}

const MIGRATION_REASON =
  "Auth database tables are missing — apply apps/web/migrations/0002_auth.sql " +
  "in the D1 console (docs/SECRETS.md), then retry.";

class MemoryAuthStore implements AuthStore {
  users = new Map<string, User>(); // provider:providerId -> user
  sessions = new Map<string, { userId: string; expiresAt: string }>();
  async upsertUser(u: Omit<User, "id" | "createdAt">) {
    const key = `${u.provider}:${u.providerId}`;
    const existing = this.users.get(key);
    if (existing) { Object.assign(existing, u); return existing; }
    const user: User = { ...u, id: crypto.randomUUID(), createdAt: new Date().toISOString() };
    this.users.set(key, user); return user;
  }
  async createSession(userId: string, tokenHash: string, expiresAt: string) {
    this.sessions.set(tokenHash, { userId, expiresAt });
  }
  async userForSession(tokenHash: string, nowIso: string) {
    const s = this.sessions.get(tokenHash);
    if (!s || s.expiresAt < nowIso) return null;
    return [...this.users.values()].find((u) => u.id === s.userId) ?? null;
  }
  async deleteSession(tokenHash: string) { this.sessions.delete(tokenHash); }
}
const memoryAuth = new MemoryAuthStore();

type Row = Record<string, unknown>;
const userFromRow = (r: Row): User => ({
  id: String(r.id), provider: String(r.provider) as Provider,
  providerId: String(r.provider_id),
  email: r.email ? String(r.email) : null,
  name: r.name ? String(r.name) : null,
  githubTokenEnc: r.github_token_enc ? String(r.github_token_enc) : null,
  createdAt: String(r.created_at),
});

class D1AuthStore implements AuthStore {
  constructor(private db: D1Like) {}
  private async guard<T>(fn: () => Promise<T>): Promise<T> {
    try { return await fn(); }
    catch (e) {
      if (/no such table/i.test(e instanceof Error ? e.message : String(e)))
        throw new AuthUnavailable(MIGRATION_REASON);
      throw e;
    }
  }
  async upsertUser(u: Omit<User, "id" | "createdAt">) {
    return this.guard(async () => {
      const now = new Date().toISOString();
      await this.db.prepare(
        `INSERT INTO users (id,provider,provider_id,email,name,github_token_enc,created_at,updated_at)
         VALUES (?,?,?,?,?,?,?,?)
         ON CONFLICT(provider,provider_id) DO UPDATE SET
           email=excluded.email, name=excluded.name,
           github_token_enc=COALESCE(excluded.github_token_enc, users.github_token_enc),
           updated_at=excluded.updated_at`,
      ).bind(crypto.randomUUID(), u.provider, u.providerId, u.email, u.name,
        u.githubTokenEnc, now, now).run();
      const r = await this.db.prepare(
        "SELECT * FROM users WHERE provider=? AND provider_id=?",
      ).bind(u.provider, u.providerId).first<Row>();
      if (!r) throw new AuthUnavailable("User could not be saved.");
      return userFromRow(r);
    });
  }
  async createSession(userId: string, tokenHash: string, expiresAt: string) {
    return this.guard(async () => {
      await this.db.prepare(
        "INSERT INTO sessions (token_hash,user_id,created_at,expires_at) VALUES (?,?,?,?)",
      ).bind(tokenHash, userId, new Date().toISOString(), expiresAt).run();
    });
  }
  async userForSession(tokenHash: string, nowIso: string) {
    return this.guard(async () => {
      const r = await this.db.prepare(
        `SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
         WHERE s.token_hash=? AND s.expires_at>?`,
      ).bind(tokenHash, nowIso).first<Row>();
      return r ? userFromRow(r) : null;
    });
  }
  async deleteSession(tokenHash: string) {
    return this.guard(async () => {
      await this.db.prepare("DELETE FROM sessions WHERE token_hash=?")
        .bind(tokenHash).run();
    });
  }
}
export function getAuthStore(env: Env): AuthStore {
  return env.DB ? new D1AuthStore(env.DB) : memoryAuth;
}
export { MemoryAuthStore };

// --- cookies ---------------------------------------------------------------
export function parseCookies(req: Request): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (req.headers.get("cookie") ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
const cookie = (name: string, value: string, maxAgeSec: number) =>
  `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSec}`;
export const sessionCookie = (token: string) =>
  cookie(SESSION_COOKIE, token, SESSION_TTL_MS / 1000);
export const clearSessionCookie = () => cookie(SESSION_COOKIE, "", 0);
export const clearStateCookie = () => cookie(STATE_COOKIE, "", 0);

// --- OAuth start: state + PKCE verifier in an HMAC-signed HttpOnly cookie --
interface StatePayload { p: Provider; s: string; v: string; exp: number }
export async function buildAuthorizeUrl(
  env: Env, provider: Provider, origin: string,
): Promise<{ url: string; stateCookie: string }> {
  const { verifier, challenge } = await pkcePair();
  const payload: StatePayload = {
    p: provider, s: randomHex(16), v: verifier, exp: Date.now() + 10 * 60_000,
  };
  const body = base64url(new TextEncoder().encode(JSON.stringify(payload)));
  const sig = await hmacHex(env.APP_SECRET!, body);
  const redirectUri = `${origin}/api/auth/callback/${provider}`;
  const params = provider === "google"
    ? new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID!, redirect_uri: redirectUri,
        response_type: "code", scope: "openid email profile",
        state: payload.s, code_challenge: challenge, code_challenge_method: "S256",
      })
    : new URLSearchParams({
        client_id: env.GITHUB_CLIENT_ID!, redirect_uri: redirectUri,
        scope: "read:user user:email repo",
        state: payload.s, code_challenge: challenge, code_challenge_method: "S256",
      });
  const base = provider === "google"
    ? "https://accounts.google.com/o/oauth2/v2/auth"
    : "https://github.com/login/oauth/authorize";
  return { url: `${base}?${params}`, stateCookie: cookie(STATE_COOKIE, `${body}.${sig}`, 600) };
}

export async function verifyStateCookie(
  env: Env, req: Request, provider: Provider, state: string | null,
): Promise<{ verifier: string }> {
  const raw = parseCookies(req)[STATE_COOKIE] ?? "";
  const dot = raw.lastIndexOf(".");
  if (dot < 1 || !state) throw new Error("Missing OAuth state");
  const body = raw.slice(0, dot), sig = raw.slice(dot + 1);
  const expected = await hmacHex(env.APP_SECRET!, body);
  if (!timingSafeEqual(sig, expected)) throw new Error("Bad OAuth state signature");
  let payload: StatePayload;
  try {
    payload = JSON.parse(new TextDecoder().decode(fromBase64url(body))) as StatePayload;
  } catch { throw new Error("Bad OAuth state"); }
  if (payload.p !== provider || payload.exp < Date.now() ||
      !timingSafeEqual(payload.s, state))
    throw new Error("OAuth state mismatch or expired");
  return { verifier: payload.v };
}

// --- OAuth callback: code exchange + profile -------------------------------
export type FetchImpl = typeof fetch;
export async function exchangeCode(
  env: Env, provider: Provider, origin: string, code: string, verifier: string,
  fetchImpl: FetchImpl = fetch,
): Promise<{ providerId: string; email: string | null; name: string | null;
             githubToken: string | null }> {
  const redirectUri = `${origin}/api/auth/callback/${provider}`;
  const tokenUrl = provider === "google"
    ? "https://oauth2.googleapis.com/token"
    : "https://github.com/login/oauth/access_token";
  const body = new URLSearchParams(provider === "google"
    ? { code, client_id: env.GOOGLE_CLIENT_ID!, client_secret: env.GOOGLE_CLIENT_SECRET!,
        redirect_uri: redirectUri, grant_type: "authorization_code", code_verifier: verifier }
    : { code, client_id: env.GITHUB_CLIENT_ID!, client_secret: env.GITHUB_CLIENT_SECRET!,
        redirect_uri: redirectUri, code_verifier: verifier });
  const tokenRes = await fetchImpl(tokenUrl, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body, signal: AbortSignal.timeout(10_000),
  });
  const tokenJson = (await tokenRes.json().catch(() => ({}))) as
    { access_token?: string };
  if (!tokenRes.ok || !tokenJson.access_token)
    throw new Error("OAuth token exchange failed");
  const accessToken = tokenJson.access_token;
  const auth = { authorization: `Bearer ${accessToken}`, accept: "application/json",
    "user-agent": "VibeVerdict/0.1" };
  if (provider === "google") {
    const r = await fetchImpl("https://openidconnect.googleapis.com/v1/userinfo",
      { headers: auth, signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new Error("Could not read Google profile");
    const p = (await r.json()) as { sub: string; email?: string; name?: string };
    return { providerId: String(p.sub), email: p.email ?? null,
             name: p.name ?? null, githubToken: null };
  }
  const r = await fetchImpl("https://api.github.com/user",
    { headers: auth, signal: AbortSignal.timeout(10_000) });
  if (!r.ok) throw new Error("Could not read GitHub profile");
  const p = (await r.json()) as { id: number; login: string; email?: string | null; name?: string | null };
  let email = p.email ?? null;
  if (!email) {
    const er = await fetchImpl("https://api.github.com/user/emails",
      { headers: auth, signal: AbortSignal.timeout(10_000) }).catch(() => null);
    if (er?.ok) {
      const list = (await er.json()) as { email: string; primary: boolean; verified: boolean }[];
      email = list.find((e) => e.primary && e.verified)?.email ??
              list.find((e) => e.verified)?.email ?? null;
    }
  }
  return { providerId: String(p.id), email, name: p.name ?? p.login,
           githubToken: accessToken };
}

/** Full callback: verify state, exchange, upsert user, create session. */
export async function completeLogin(
  env: Env, req: Request, provider: Provider, fetchImpl: FetchImpl = fetch,
): Promise<{ user: User; sessionToken: string }> {
  const url = new URL(req.url);
  const code = url.searchParams.get("code");
  if (!code) throw new Error("Missing authorization code");
  const { verifier } = await verifyStateCookie(
    env, req, provider, url.searchParams.get("state"));
  const profile = await exchangeCode(env, provider, url.origin, code, verifier, fetchImpl);
  const githubTokenEnc = profile.githubToken && env.APP_SECRET
    ? await encryptSecret(env.APP_SECRET, profile.githubToken) : null;
  const store = getAuthStore(env);
  const user = await store.upsertUser({
    provider, providerId: profile.providerId, email: profile.email,
    name: profile.name, githubTokenEnc,
  });
  const sessionToken = randomHex(32);
  await store.createSession(user.id, await sha256Hex(sessionToken),
    new Date(Date.now() + SESSION_TTL_MS).toISOString());
  return { user, sessionToken };
}

export async function currentUser(env: Env, req: Request): Promise<User | null> {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  try {
    return await getAuthStore(env).userForSession(
      await sha256Hex(token), new Date().toISOString());
  } catch { return null; } // pre-migration / DB hiccup: treat as signed out
}
export async function logout(env: Env, req: Request): Promise<void> {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (token && /^[0-9a-f]{64}$/.test(token))
    await getAuthStore(env).deleteSession(await sha256Hex(token)).catch(() => {});
}
/** Decrypt the stored GitHub token for a private-repo audit (server-side only). */
export async function githubTokenFor(env: Env, user: User | null): Promise<string | null> {
  if (!user?.githubTokenEnc || !env.APP_SECRET) return null;
  return decryptSecret(env.APP_SECRET, user.githubTokenEnc);
}
export const publicUser = (u: User) =>
  ({ id: u.id, provider: u.provider, email: u.email, name: u.name });
