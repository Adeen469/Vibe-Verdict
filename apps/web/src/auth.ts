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
  base64url, decryptSecret, encryptSecret, fromBase64url, hashPassword, hmacHex,
  pkcePair, randomHex, sha256Hex, timingSafeEqual, verifyPassword,
} from "./crypto-util";
import { emailConfig, sendEmail } from "./email";
import type { D1Like } from "./store";
import type { Env } from "./types";

export type Provider = "google" | "github" | "email";
export type OAuthProvider = "google" | "github";
export interface User {
  id: string; provider: Provider; providerId: string;
  email: string | null; name: string | null;
  githubTokenEnc: string | null; createdAt: string;
  /** All providers linked to this ONE account (migration 0003). */
  providers: Provider[];
}
export interface LoginProfile {
  provider: OAuthProvider; providerId: string;
  email: string | null; emailVerified: boolean;
  name: string | null; githubTokenEnc: string | null;
}
const normEmail = (e: string | null) => e?.trim().toLowerCase() || null;
/** Secrets pasted via .env/dashboard can carry stray whitespace/newlines
 *  or surrounding quotes (KEY="value" copied whole); strip those paste
 *  artifacts before use so they cannot break OAuth/HMAC. Real Google/
 *  GitHub client ids/secrets never start+end with a matching quote. */
export const cleanSecret = (v: string | undefined) => {
  let s = v?.trim();
  if (s && s.length >= 2 &&
      ((s.startsWith('"') && s.endsWith('"')) ||
       (s.startsWith("'") && s.endsWith("'"))))
    s = s.slice(1, -1).trim();
  return s || undefined;
};
const cleanEnv = (env: Env): Env => ({ ...env,
  APP_SECRET: cleanSecret(env.APP_SECRET),
  GOOGLE_CLIENT_ID: cleanSecret(env.GOOGLE_CLIENT_ID),
  GOOGLE_CLIENT_SECRET: cleanSecret(env.GOOGLE_CLIENT_SECRET),
  GITHUB_CLIENT_ID: cleanSecret(env.GITHUB_CLIENT_ID),
  GITHUB_CLIENT_SECRET: cleanSecret(env.GITHUB_CLIENT_SECRET) });
export const SESSION_COOKIE = "vv_session";
export const STATE_COOKIE = "vv_oauth_state";
export const SESSION_TTL_MS = 30 * 24 * 3600_000;

export interface AuthConfig {
  google: boolean; github: boolean; emailPassword: boolean; required: boolean;
  /** Why auth (or a provider) is unavailable; null when fully configured. */
  reason: string | null;
}
export function authConfig(envIn: Env): AuthConfig {
  const env = cleanEnv(envIn);
  const required = env.AUTH_REQUIRED === "true";
  const google = !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET && env.APP_SECRET);
  const github = !!(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET && env.APP_SECRET);
  // Email-password needs verification/reset mail, so it stays honestly
  // disabled until the dedicated Gmail sender is configured too.
  const emailPassword = !!env.APP_SECRET && emailConfig(env).enabled;
  return {
    google, github, emailPassword, required,
    // Public-facing reason only: never expose secret names or internal
    // file paths to unauthenticated users (see docs/SECRETS.md internally).
    reason: google && github && emailPassword ? null : "Login coming soon.",
  };
}
export const providerEnabled = (env: Env, p: OAuthProvider) => authConfig(env)[p];

// --- user/session store ----------------------------------------------------
export interface EmailCredential {
  userId: string; email: string; passwordHash: string; emailVerified: boolean;
}
export type AuthTokenPurpose = "verify" | "reset";
export interface AuthStore {
  upsertUser(u: Omit<User, "id" | "createdAt" | "providers" | "provider"> & { provider: OAuthProvider }): Promise<User>;
  /** Resolve a login to ONE account: existing identity, else the logged-in
   *  account (connect flow), else a verified-email match, else a new user.
   *  Never merges an identity that belongs to a different account. */
  loginUser(profile: LoginProfile, linkToUserId?: string | null): Promise<User>;
  createSession(userId: string, tokenHash: string, expiresAt: string): Promise<void>;
  userForSession(tokenHash: string, nowIso: string): Promise<User | null>;
  deleteSession(tokenHash: string): Promise<void>;
  deleteUserSessions(userId: string): Promise<void>;
  userById(userId: string): Promise<User | null>;
  credentialByEmail(email: string): Promise<EmailCredential | null>;
  credentialForUser(userId: string): Promise<EmailCredential | null>;
  /** Create email account unless the email already belongs to an account
   *  (credential or verified OAuth identity). Returns null when it does —
   *  caller answers generically either way (no enumeration). */
  createEmailAccount(email: string, passwordHash: string): Promise<User | null>;
  setCredential(userId: string, email: string, passwordHash: string,
    emailVerified: boolean): Promise<void>;
  markEmailVerified(userId: string, email: string): Promise<void>;
  createAuthToken(userId: string, email: string, purpose: AuthTokenPurpose,
    tokenHash: string, expiresAt: string): Promise<void>;
  consumeAuthToken(purpose: AuthTokenPurpose, tokenHash: string,
    nowIso: string): Promise<{ userId: string; email: string } | null>;
  /** True when this user has a verified identity/credential for email. */
  hasVerifiedEmail(userId: string, email: string): Promise<boolean>;
}
export class AuthUnavailable extends Error {}
export class AuthConflict extends Error {}
/** Non-sensitive stage code for login diagnostics (no secrets/tokens).
 *  providerError is the provider's own OAuth error code only (e.g.
 *  invalid_client, invalid_grant, bad_verification_code) — safe to show. */
export class LoginStageError extends Error {
  constructor(public code: string, message: string,
              public providerError?: string) {
    super(message); this.name = "LoginStageError";
  }
}

// Internal detail (migrations 0002/0003 not applied) stays in docs/SECRETS.md;
// the public reason must not leak internal paths.
const MIGRATION_REASON = "Login coming soon.";

class MemoryAuthStore implements AuthStore {
  usersById = new Map<string, User>();
  identities = new Map<string, { userId: string; email: string | null;
    emailVerified: boolean }>(); // provider:providerId
  credentials = new Map<string, EmailCredential>(); // by email
  authTokens = new Map<string, { userId: string; email: string;
    purpose: AuthTokenPurpose; expiresAt: string; used: boolean }>();
  sessions = new Map<string, { userId: string; expiresAt: string }>();
  private providersOf(userId: string): Provider[] {
    const out: Provider[] = [];
    for (const [key, v] of this.identities)
      if (v.userId === userId) {
        const prov = key.split(":")[0] as Provider;
        if (!out.includes(prov)) out.push(prov);
      }
    if ([...this.credentials.values()].some((c) => c.userId === userId))
      out.push("email");
    return out;
  }
  async loginUser(profile: LoginProfile, linkToUserId?: string | null) {
    const email = normEmail(profile.email);
    const key = `${profile.provider}:${profile.providerId}`;
    const ident = this.identities.get(key);
    if (ident && linkToUserId && ident.userId !== linkToUserId)
      throw new AuthConflict(
        `This ${profile.provider} account is already linked to a different ` +
        "Vibe Verdict account. Log in with that account instead; accounts " +
        "are never merged automatically.");
    let user: User | undefined;
    if (linkToUserId) {
      user = this.usersById.get(linkToUserId);
      if (!user) throw new AuthUnavailable("Your session is no longer valid — log in again, then connect.");
    } else if (ident) {
      user = this.usersById.get(ident.userId);
    } else if (profile.emailVerified && email) {
      const matches = [...this.usersById.values()].filter((u) =>
        normEmail(u.email) === email && this.verifiedEmailOf(u.id, email));
      if (matches.length > 1)
        throw new AuthConflict("Multiple accounts share this verified email; contact support to merge them safely.");
      user = matches[0];
    }
    if (!user) {
      user = { id: crypto.randomUUID(), provider: profile.provider,
        providerId: profile.providerId, email, name: profile.name,
        githubTokenEnc: profile.githubTokenEnc,
        createdAt: new Date().toISOString(), providers: [] };
      this.usersById.set(user.id, user);
    } else {
      user.email ??= email;
      user.name ??= profile.name;
      if (profile.githubTokenEnc) user.githubTokenEnc = profile.githubTokenEnc;
    }
    this.identities.set(key, { userId: user.id, email,
      emailVerified: profile.emailVerified });
    user.providers = this.providersOf(user.id);
    return user;
  }
  async upsertUser(u: Omit<User, "id" | "createdAt" | "providers" | "provider"> & { provider: OAuthProvider }) {
    return this.loginUser({ ...u, emailVerified: false });
  }
  async createSession(userId: string, tokenHash: string, expiresAt: string) {
    this.sessions.set(tokenHash, { userId, expiresAt });
  }
  async userForSession(tokenHash: string, nowIso: string) {
    const s = this.sessions.get(tokenHash);
    if (!s || s.expiresAt < nowIso) return null;
    const user = this.usersById.get(s.userId) ?? null;
    if (user) user.providers = this.providersOf(user.id);
    return user;
  }
  async deleteSession(tokenHash: string) { this.sessions.delete(tokenHash); }
  async deleteUserSessions(userId: string) {
    for (const [k, v] of this.sessions) if (v.userId === userId) this.sessions.delete(k);
  }
  private verifiedEmailOf(userId: string, email: string): boolean {
    const cred = this.credentials.get(email);
    if (cred?.userId === userId && cred.emailVerified) return true;
    return [...this.identities.values()].some((i) =>
      i.userId === userId && i.emailVerified && normEmail(i.email) === email);
  }
  async hasVerifiedEmail(userId: string, email: string) {
    return this.verifiedEmailOf(userId, normEmail(email) ?? "");
  }
  async userById(userId: string) {
    const u = this.usersById.get(userId) ?? null;
    if (u) u.providers = this.providersOf(u.id);
    return u;
  }
  async credentialByEmail(email: string) {
    return this.credentials.get(normEmail(email) ?? "") ?? null;
  }
  async credentialForUser(userId: string) {
    return [...this.credentials.values()].find((c) => c.userId === userId) ?? null;
  }
  async createEmailAccount(emailRaw: string, passwordHash: string) {
    const email = normEmail(emailRaw)!;
    if (this.credentials.has(email)) return null;
    // Verified OAuth account already owns this email: no second account,
    // no credential attached without logging in first (takeover guard).
    const owner = [...this.usersById.values()].find((u) =>
      normEmail(u.email) === email && this.verifiedEmailOf(u.id, email));
    if (owner) return null;
    const user: User = { id: crypto.randomUUID(), provider: "email",
      providerId: `email:${crypto.randomUUID()}`, email, name: null,
      githubTokenEnc: null, createdAt: new Date().toISOString(), providers: ["email"] };
    this.usersById.set(user.id, user);
    this.credentials.set(email, { userId: user.id, email, passwordHash,
      emailVerified: false });
    return user;
  }
  async setCredential(userId: string, emailRaw: string, passwordHash: string,
    emailVerified: boolean) {
    const email = normEmail(emailRaw)!;
    const existing = this.credentials.get(email);
    if (existing && existing.userId !== userId)
      throw new AuthConflict("That email is already used by a different account.");
    for (const [k, c] of this.credentials)
      if (c.userId === userId && k !== email) this.credentials.delete(k);
    this.credentials.set(email, { userId, email, passwordHash, emailVerified });
    const u = this.usersById.get(userId);
    if (u) { u.email ??= email; u.providers = this.providersOf(userId); }
  }
  async markEmailVerified(userId: string, emailRaw: string) {
    const email = normEmail(emailRaw)!;
    const cred = this.credentials.get(email);
    if (cred?.userId === userId) cred.emailVerified = true;
    const u = this.usersById.get(userId);
    if (u && !u.email) u.email = email;
  }
  async createAuthToken(userId: string, email: string, purpose: AuthTokenPurpose,
    tokenHash: string, expiresAt: string) {
    for (const [k, t] of this.authTokens)
      if (t.userId === userId && t.purpose === purpose && !t.used)
        this.authTokens.delete(k); // only the newest link works
    this.authTokens.set(tokenHash, { userId, email: normEmail(email)!, purpose,
      expiresAt, used: false });
  }
  async consumeAuthToken(purpose: AuthTokenPurpose, tokenHash: string, nowIso: string) {
    const t = this.authTokens.get(tokenHash);
    if (!t || t.used || t.purpose !== purpose || t.expiresAt < nowIso) return null;
    t.used = true;
    return { userId: t.userId, email: t.email };
  }
}
const memoryAuth = new MemoryAuthStore();

type Row = Record<string, unknown>;
const userFromRow = (r: Row, providers?: Provider[]): User => ({
  id: String(r.id),
  // Email accounts carry a sentinel provider_id (legacy CHECK constraint
  // on users.provider); their credential lives in email_credentials.
  provider: String(r.provider_id).startsWith("email:")
    ? "email" : String(r.provider) as Provider,
  providerId: String(r.provider_id),
  email: r.email ? String(r.email) : null,
  name: r.name ? String(r.name) : null,
  githubTokenEnc: r.github_token_enc ? String(r.github_token_enc) : null,
  createdAt: String(r.created_at),
  providers: providers ?? (typeof r.providers === "string" && r.providers
    ? [...new Set(r.providers.split(","))] as Provider[]
    : [String(r.provider) as Provider]),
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
  private async providersOf(userId: string): Promise<Provider[]> {
    const { results } = await this.db.prepare(
      "SELECT DISTINCT provider FROM user_identities WHERE user_id=?",
    ).bind(userId).all<Row>();
    const out = results.map((r) => String(r.provider) as Provider);
    try {
      const cred = await this.db.prepare(
        "SELECT user_id FROM email_credentials WHERE user_id=?",
      ).bind(userId).first<Row>();
      if (cred) out.push("email");
    } catch (e) {
      if (!/no such table/i.test(e instanceof Error ? e.message : ""))
        throw e; // pre-0004: OAuth providers only
    }
    return out;
  }
  async loginUser(profile: LoginProfile, linkToUserId?: string | null) {
    return this.guard(async () => {
      const now = new Date().toISOString();
      const email = normEmail(profile.email);
      const ident = await this.db.prepare(
        "SELECT user_id FROM user_identities WHERE provider=? AND provider_id=?",
      ).bind(profile.provider, profile.providerId).first<Row>();
      const identUserId = ident ? String(ident.user_id) : null;
      if (identUserId && linkToUserId && identUserId !== linkToUserId)
        throw new AuthConflict(
          `This ${profile.provider} account is already linked to a different ` +
          "Vibe Verdict account. Log in with that account instead; accounts " +
          "are never merged automatically.");
      let row: Row | null = null;
      if (linkToUserId) {
        row = await this.db.prepare("SELECT * FROM users WHERE id=?")
          .bind(linkToUserId).first<Row>();
        if (!row) throw new AuthUnavailable("Your session is no longer valid — log in again, then connect.");
      } else if (identUserId) {
        row = await this.db.prepare("SELECT * FROM users WHERE id=?")
          .bind(identUserId).first<Row>();
      } else if (profile.emailVerified && email) {
        // Dedupe ONLY on a provider-verified email matching an existing
        // account. Unverified/missing email never auto-merges (security).
        let results: Row[];
        try {
          ({ results } = await this.db.prepare(
            `SELECT u.* FROM users u WHERE lower(u.email)=? AND (
               EXISTS (SELECT 1 FROM user_identities i WHERE i.user_id=u.id
                         AND i.email=? AND i.email_verified=1)
               OR EXISTS (SELECT 1 FROM email_credentials c
                         WHERE c.user_id=u.id AND c.email=?
                           AND c.email_verified=1))
             ORDER BY u.created_at LIMIT 2`,
          ).bind(email, email, email).all<Row>());
        } catch (e) {
          if (!/no such table/i.test(e instanceof Error ? e.message : ""))
            throw e;
          // Pre-0004: verified identity match only.
          ({ results } = await this.db.prepare(
            `SELECT u.* FROM users u WHERE lower(u.email)=? AND EXISTS (
               SELECT 1 FROM user_identities i WHERE i.user_id=u.id
                 AND i.email=? AND i.email_verified=1)
             ORDER BY u.created_at LIMIT 2`,
          ).bind(email, email).all<Row>());
        }
        if (results.length > 1)
          throw new AuthConflict("Multiple accounts share this verified email; contact support to merge them safely.");
        row = results[0] ?? null;
      }
      if (!row) {
        const id = crypto.randomUUID();
        await this.db.prepare(
          `INSERT INTO users (id,provider,provider_id,email,name,github_token_enc,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?)`,
        ).bind(id, profile.provider, profile.providerId, email, profile.name,
          profile.githubTokenEnc, now, now).run();
        row = await this.db.prepare("SELECT * FROM users WHERE id=?")
          .bind(id).first<Row>();
        if (!row) throw new AuthUnavailable("User could not be saved.");
      } else {
        await this.db.prepare(
          `UPDATE users SET email=COALESCE(email,?), name=COALESCE(name,?),
             github_token_enc=COALESCE(?,github_token_enc), updated_at=?
           WHERE id=?`,
        ).bind(email, profile.name, profile.githubTokenEnc, now, String(row.id)).run();
        row = await this.db.prepare("SELECT * FROM users WHERE id=?")
          .bind(String(row.id)).first<Row>();
        if (!row) throw new AuthUnavailable("User could not be saved.");
      }
      const userId = String(row.id);
      await this.db.prepare(
        `INSERT OR IGNORE INTO user_identities
           (provider,provider_id,user_id,email,email_verified,created_at,updated_at)
         VALUES (?,?,?,?,?,?,?)`,
      ).bind(profile.provider, profile.providerId, userId, email,
        profile.emailVerified ? 1 : 0, now, now).run();
      const check = await this.db.prepare(
        "SELECT user_id FROM user_identities WHERE provider=? AND provider_id=?",
      ).bind(profile.provider, profile.providerId).first<Row>();
      if (!check || String(check.user_id) !== userId)
        throw new AuthConflict(
          `This ${profile.provider} account is already linked to a different ` +
          "Vibe Verdict account. Log in with that account instead.");
      await this.db.prepare(
        `UPDATE user_identities SET email=?, email_verified=?, updated_at=?
         WHERE provider=? AND provider_id=? AND user_id=?`,
      ).bind(email, profile.emailVerified ? 1 : 0, now,
        profile.provider, profile.providerId, userId).run();
      return userFromRow(row, await this.providersOf(userId));
    });
  }
  async upsertUser(u: Omit<User, "id" | "createdAt" | "providers" | "provider"> & { provider: OAuthProvider }) {
    return this.loginUser({ ...u, emailVerified: false });
  }
  async createSession(userId: string, tokenHash: string, expiresAt: string) {
    return this.guard(async () => {
      await this.db.prepare(
        "INSERT INTO sessions (token_hash,user_id,created_at,expires_at) VALUES (?,?,?,?)",
      ).bind(tokenHash, userId, new Date().toISOString(), expiresAt).run();
    });
  }
  async userForSession(tokenHash: string, nowIso: string) {
    try {
      const r = await this.db.prepare(
        `SELECT u.*, GROUP_CONCAT(DISTINCT i.provider) AS providers,
           EXISTS (SELECT 1 FROM email_credentials c WHERE c.user_id=u.id)
             AS has_email
         FROM sessions s JOIN users u ON u.id=s.user_id
         LEFT JOIN user_identities i ON i.user_id=u.id
         WHERE s.token_hash=? AND s.expires_at>? GROUP BY u.id`,
      ).bind(tokenHash, nowIso).first<Row>();
      if (!r) return null;
      const user = userFromRow(r);
      if (Number(r.has_email) === 1 && !user.providers.includes("email"))
        user.providers.push("email");
      if (user.providers.length === 1 && user.providers[0] === "google" &&
          String(r.provider_id).startsWith("email:"))
        user.providers = ["email"];
      return user;
    } catch (e) {
      // Pre-0003/0004: session still readable, providers = primary only.
      if (!/no such table/i.test(e instanceof Error ? e.message : String(e)))
        throw e;
      return this.guard(async () => {
        const r = await this.db.prepare(
          `SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
           WHERE s.token_hash=? AND s.expires_at>?`,
        ).bind(tokenHash, nowIso).first<Row>();
        return r ? userFromRow(r) : null;
      });
    }
  }
  async deleteSession(tokenHash: string) {
    return this.guard(async () => {
      await this.db.prepare("DELETE FROM sessions WHERE token_hash=?")
        .bind(tokenHash).run();
    });
  }
  async deleteUserSessions(userId: string) {
    return this.guard(async () => {
      await this.db.prepare("DELETE FROM sessions WHERE user_id=?")
        .bind(userId).run();
    });
  }
  async userById(userId: string) {
    return this.guard(async () => {
      const r = await this.db.prepare("SELECT * FROM users WHERE id=?")
        .bind(userId).first<Row>();
      return r ? userFromRow(r, await this.providersOf(userId)) : null;
    });
  }
  private credFromRow(r: Row | null): EmailCredential | null {
    return r ? { userId: String(r.user_id), email: String(r.email),
      passwordHash: String(r.password_hash),
      emailVerified: Number(r.email_verified) === 1 } : null;
  }
  async credentialByEmail(email: string) {
    return this.guard(async () => this.credFromRow(await this.db.prepare(
      "SELECT * FROM email_credentials WHERE email=?",
    ).bind(normEmail(email)).first<Row>()));
  }
  async credentialForUser(userId: string) {
    return this.guard(async () => this.credFromRow(await this.db.prepare(
      "SELECT * FROM email_credentials WHERE user_id=?",
    ).bind(userId).first<Row>()));
  }
  async hasVerifiedEmail(userId: string, emailRaw: string) {
    const email = normEmail(emailRaw);
    return this.guard(async () => {
      const ident = await this.db.prepare(
        `SELECT user_id FROM user_identities
         WHERE user_id=? AND email=? AND email_verified=1`,
      ).bind(userId, email).first<Row>();
      if (ident) return true;
      try {
        const cred = await this.db.prepare(
          `SELECT user_id FROM email_credentials
           WHERE user_id=? AND email=? AND email_verified=1`,
        ).bind(userId, email).first<Row>();
        return !!cred;
      } catch (e) {
        if (/no such table/i.test(e instanceof Error ? e.message : ""))
          return false;
        throw e;
      }
    });
  }
  async createEmailAccount(emailRaw: string, passwordHash: string) {
    const email = normEmail(emailRaw)!;
    return this.guard(async () => {
      if (await this.credentialByEmail(email)) return null;
      const { results } = await this.db.prepare(
        `SELECT u.id FROM users u WHERE lower(u.email)=? AND EXISTS (
           SELECT 1 FROM user_identities i WHERE i.user_id=u.id
             AND i.email=? AND i.email_verified=1) LIMIT 1`,
      ).bind(email, email).all<Row>();
      if (results.length) return null; // verified OAuth owner: log in first
      const now = new Date().toISOString();
      const id = crypto.randomUUID();
      // Sentinel provider/provider_id: legacy users.provider CHECK only
      // allows google/github; the credential table is the real anchor.
      await this.db.prepare(
        `INSERT INTO users (id,provider,provider_id,email,name,github_token_enc,created_at,updated_at)
         VALUES (?,'google',?,?,NULL,NULL,?,?)`,
      ).bind(id, `email:${id}`, email, now, now).run();
      try {
        await this.db.prepare(
          `INSERT INTO email_credentials
             (user_id,email,password_hash,email_verified,created_at,updated_at)
           VALUES (?,?,?,0,?,?)`,
        ).bind(id, email, passwordHash, now, now).run();
      } catch (e) {
        await this.db.prepare("DELETE FROM users WHERE id=?").bind(id)
          .run().catch(() => {});
        if (/unique|constraint/i.test(e instanceof Error ? e.message : ""))
          return null;
        throw e;
      }
      return this.userById(id);
    });
  }
  async setCredential(userId: string, emailRaw: string, passwordHash: string,
    emailVerified: boolean) {
    const email = normEmail(emailRaw)!;
    return this.guard(async () => {
      const existing = await this.credentialByEmail(email);
      if (existing && existing.userId !== userId)
        throw new AuthConflict("That email is already used by a different account.");
      const now = new Date().toISOString();
      await this.db.prepare(
        `INSERT INTO email_credentials
           (user_id,email,password_hash,email_verified,created_at,updated_at)
         VALUES (?,?,?,?,?,?)
         ON CONFLICT(user_id) DO UPDATE SET email=excluded.email,
           password_hash=excluded.password_hash,
           email_verified=excluded.email_verified,
           updated_at=excluded.updated_at`,
      ).bind(userId, email, passwordHash, emailVerified ? 1 : 0, now, now).run();
      await this.db.prepare(
        "UPDATE users SET email=COALESCE(email,?), updated_at=? WHERE id=?",
      ).bind(email, now, userId).run();
    });
  }
  async markEmailVerified(userId: string, emailRaw: string) {
    const email = normEmail(emailRaw)!;
    return this.guard(async () => {
      const now = new Date().toISOString();
      await this.db.prepare(
        `UPDATE email_credentials SET email_verified=1, updated_at=?
         WHERE user_id=? AND email=?`,
      ).bind(now, userId, email).run();
      await this.db.prepare(
        "UPDATE users SET email=COALESCE(email,?), updated_at=? WHERE id=?",
      ).bind(email, now, userId).run();
    });
  }
  async createAuthToken(userId: string, email: string, purpose: AuthTokenPurpose,
    tokenHash: string, expiresAt: string) {
    return this.guard(async () => {
      await this.db.prepare(
        "DELETE FROM auth_tokens WHERE user_id=? AND purpose=? AND used_at IS NULL",
      ).bind(userId, purpose).run();
      await this.db.prepare(
        `INSERT INTO auth_tokens
           (token_hash,user_id,email,purpose,expires_at,used_at,created_at)
         VALUES (?,?,?,?,?,NULL,?)`,
      ).bind(tokenHash, userId, normEmail(email), purpose, expiresAt,
        new Date().toISOString()).run();
    });
  }
  async consumeAuthToken(purpose: AuthTokenPurpose, tokenHash: string, nowIso: string) {
    return this.guard(async () => {
      const res = await this.db.prepare(
        `UPDATE auth_tokens SET used_at=?
         WHERE token_hash=? AND purpose=? AND used_at IS NULL AND expires_at>?`,
      ).bind(nowIso, tokenHash, purpose, nowIso).run() as
        { meta?: { changes?: number } };
      if (!res?.meta?.changes) return null;
      const r = await this.db.prepare(
        "SELECT user_id,email FROM auth_tokens WHERE token_hash=?",
      ).bind(tokenHash).first<Row>();
      return r ? { userId: String(r.user_id), email: String(r.email) } : null;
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
/** A post-login redirect target: only a same-site relative path is ever
 *  accepted ("/authorize/device?user_code=XXXX-XXXX" etc.) — never an
 *  absolute URL, so it cannot become an open redirect. */
export function safeReturnTo(v: string | null | undefined): string | null {
  if (!v || !v.startsWith("/") || v.startsWith("//") || v.includes("\\")) return null;
  return v;
}
interface StatePayload { p: OAuthProvider; s: string; v: string; exp: number; link?: string; next?: string }
export async function buildAuthorizeUrl(
  envIn: Env, provider: OAuthProvider, origin: string, linkToUserId?: string | null,
  returnTo?: string | null,
): Promise<{ url: string; stateCookie: string }> {
  const env = cleanEnv(envIn);
  const { verifier, challenge } = await pkcePair();
  const next = safeReturnTo(returnTo);
  const payload: StatePayload = {
    p: provider, s: randomHex(16), v: verifier, exp: Date.now() + 10 * 60_000,
    ...(linkToUserId ? { link: linkToUserId } : {}),
    ...(next ? { next } : {}),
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
  envIn: Env, req: Request, provider: OAuthProvider, state: string | null,
): Promise<{ verifier: string; linkToUserId: string | null; returnTo: string | null }> {
  const env = cleanEnv(envIn);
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
  return { verifier: payload.v, linkToUserId: payload.link ?? null,
    returnTo: safeReturnTo(payload.next ?? null) };
}

// --- OAuth callback: code exchange + profile -------------------------------
export type FetchImpl = typeof fetch;
export async function exchangeCode(
  envIn: Env, provider: OAuthProvider, origin: string, code: string, verifier: string,
  fetchImpl: FetchImpl = fetch,
): Promise<{ providerId: string; email: string | null; emailVerified: boolean;
             name: string | null; githubToken: string | null }> {
  const env = cleanEnv(envIn);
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
    { access_token?: string; error?: string };
  if (!tokenRes.ok || !tokenJson.access_token) {
    // Provider error code only (e.g. invalid_client, invalid_grant,
    // redirect_uri_mismatch, bad_verification_code) — never code/token/secret.
    // Note GitHub returns HTTP 200 with an error JSON for a bad code.
    const providerError = /^[a-z0-9_]+$/i.test(tokenJson.error ?? "")
      ? tokenJson.error : undefined;
    throw new LoginStageError("token_exchange_failed",
      `OAuth token exchange failed (HTTP ${tokenRes.status}` +
      `${providerError ? `:${providerError}` : ""})`, providerError);
  }
  const accessToken = tokenJson.access_token;
  const auth = { authorization: `Bearer ${accessToken}`, accept: "application/json",
    "user-agent": "VibeVerdict/0.1" };
  if (provider === "google") {
    const r = await fetchImpl("https://openidconnect.googleapis.com/v1/userinfo",
      { headers: auth, signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new LoginStageError("profile_fetch_failed", `Could not read Google profile (HTTP ${r.status})`);
    const p = (await r.json()) as { sub: string; email?: string; name?: string;
      email_verified?: boolean | string };
    if (!p.sub) throw new LoginStageError("profile_fetch_failed", "Google profile missing subject id");
    return { providerId: String(p.sub), email: p.email ?? null,
             emailVerified: p.email_verified === true || p.email_verified === "true",
             name: p.name ?? null, githubToken: null };
  }
  const r = await fetchImpl("https://api.github.com/user",
    { headers: auth, signal: AbortSignal.timeout(10_000) });
  if (!r.ok) throw new LoginStageError("profile_fetch_failed", `Could not read GitHub profile (HTTP ${r.status})`);
  const p = (await r.json()) as { id: number; login: string; email?: string | null; name?: string | null };
  // Verified status comes only from /user/emails; the public profile email
  // alone is NOT proof of ownership, so it never triggers auto-merge.
  let email = p.email ?? null;
  let emailVerified = false;
  const er = await fetchImpl("https://api.github.com/user/emails",
    { headers: auth, signal: AbortSignal.timeout(10_000) }).catch(() => null);
  if (er?.ok) {
    const list = (await er.json()) as { email: string; primary: boolean; verified: boolean }[];
    const verified = list.filter((e) => e.verified);
    const chosen = verified.find((e) => e.primary) ??
      verified.find((e) => normEmail(e.email) === normEmail(email)) ?? verified[0];
    if (chosen) { email = chosen.email; emailVerified = true; }
  }
  return { providerId: String(p.id), email, emailVerified,
           name: p.name ?? p.login, githubToken: accessToken };
}

/** Full callback: verify state, exchange, upsert user, create session. */
export async function completeLogin(
  env: Env, req: Request, provider: OAuthProvider, fetchImpl: FetchImpl = fetch,
): Promise<{ user: User; sessionToken: string; returnTo: string | null }> {
  const url = new URL(req.url);
  const code = url.searchParams.get("code");
  if (!code) throw new LoginStageError("missing_code", "Missing authorization code");
  let verifier: string, linkToUserId: string | null, returnTo: string | null;
  try {
    ({ verifier, linkToUserId, returnTo } = await verifyStateCookie(
      env, req, provider, url.searchParams.get("state")));
  } catch (e) {
    throw new LoginStageError("state_check_failed",
      e instanceof Error ? e.message : "OAuth state check failed");
  }
  if (linkToUserId) {
    const sessionUser = await currentUser(env, req);
    if (!sessionUser || sessionUser.id !== linkToUserId)
      throw new AuthConflict(
        "Connect flow needs you logged in as the same account — log in first, then use Connect again.");
  }
  const profile = await exchangeCode(env, provider, url.origin, code, verifier, fetchImpl);
  const githubTokenEnc = profile.githubToken && env.APP_SECRET
    ? await encryptSecret(env.APP_SECRET, profile.githubToken) : null;
  const store = getAuthStore(env);
  let user: User;
  try {
    user = await store.loginUser({
      provider, providerId: profile.providerId, email: profile.email,
      emailVerified: profile.emailVerified, name: profile.name, githubTokenEnc,
    }, linkToUserId);
  } catch (e) {
    if (e instanceof AuthConflict || e instanceof AuthUnavailable) throw e;
    throw new LoginStageError("db_save_failed",
      e instanceof Error ? e.message : "Could not save user");
  }
  const sessionToken = randomHex(32);
  try {
    await store.createSession(user.id, await sha256Hex(sessionToken),
      new Date(Date.now() + SESSION_TTL_MS).toISOString());
  } catch (e) {
    throw new LoginStageError("session_save_failed",
      e instanceof Error ? e.message : "Could not create session");
  }
  return { user, sessionToken, returnTo };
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
// --- email + password ------------------------------------------------------
// Secure defaults (documented in docs/SECRETS.md + privacy page):
// * Email-password is enabled only when APP_SECRET + the Gmail sender are
//   configured, because verification/reset mail must actually be sendable.
// * Unverified email accounts CANNOT log in (and therefore cannot audit
//   as a registered user, connect providers, or receive report email).
// * Signup/forgot/resend always answer generically (no enumeration).
// * A verified OAuth login merges only into an account that verified the
//   same email; an unverified signup can never capture an OAuth account.
export type Mailer = (to: string, subject: string, text: string) =>
  Promise<{ ok: boolean; reason?: string }>;
const defaultMailer = (env: Env): Mailer =>
  (to, subject, text) => sendEmail(env, to, subject, text);
export const GENERIC_AUTH_MESSAGE =
  "If that email can be used, we sent a link to it. Check your inbox.";
export function validateEmail(raw: unknown): string {
  if (typeof raw !== "string") throw new Error("Enter a valid email address.");
  const email = normEmail(raw);
  if (!email || email.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email))
    throw new Error("Enter a valid email address.");
  return email;
}
export function validatePassword(raw: unknown, email?: string): string {
  if (typeof raw !== "string" || raw.length < 12 || raw.length > 128)
    throw new Error("Password must be 12 to 128 characters.");
  if (email && raw.toLowerCase() === email.split("@")[0].toLowerCase())
    throw new Error("Password must not be your email name.");
  if (/^(.)\1+$/.test(raw))
    throw new Error("Password is too weak — use a longer passphrase.");
  return raw;
}
async function sendAuthLink(
  env: Env, origin: string, userId: string, email: string,
  purpose: AuthTokenPurpose, mailer?: Mailer,
): Promise<void> {
  const token = randomHex(32);
  const ttl = purpose === "verify" ? 24 * 3600_000 : 3600_000;
  await getAuthStore(env).createAuthToken(userId, email, purpose,
    await sha256Hex(token), new Date(Date.now() + ttl).toISOString());
  const param = purpose === "verify" ? "verifyToken" : "resetToken";
  const link = `${origin}/?${param}=${token}`;
  const subject = purpose === "verify"
    ? "Verify your Vibe Verdict email" : "Reset your Vibe Verdict password";
  const text = purpose === "verify"
    ? `Welcome to Vibe Verdict. Verify your email (link valid 24 hours):\n${link}\n\nIf you did not sign up, ignore this email.`
    : `Reset your Vibe Verdict password (link valid 1 hour, one use):\n${link}\n\nIf you did not ask for this, ignore this email.`;
  await (mailer ?? defaultMailer(env))(email, subject, text).catch(() => {});
}
/** Always generic from the caller's view. */
export async function signupEmail(
  env: Env, origin: string, emailRaw: unknown, passwordRaw: unknown,
  mailer?: Mailer,
): Promise<void> {
  const email = validateEmail(emailRaw);
  const password = validatePassword(passwordRaw, email);
  const store = getAuthStore(env);
  const user = await store.createEmailAccount(email, await hashPassword(password));
  if (user) {
    await sendAuthLink(env, origin, user.id, email, "verify", mailer);
    return;
  }
  // Existing unverified credential: resend verification (password NOT
  // overwritten). Existing verified/OAuth account: send nothing.
  const cred = await store.credentialByEmail(email);
  if (cred && !cred.emailVerified)
    await sendAuthLink(env, origin, cred.userId, email, "verify", mailer);
}
export async function resendVerification(
  env: Env, origin: string, emailRaw: unknown, mailer?: Mailer,
): Promise<void> {
  const email = validateEmail(emailRaw);
  const cred = await getAuthStore(env).credentialByEmail(email);
  if (cred && !cred.emailVerified)
    await sendAuthLink(env, origin, cred.userId, email, "verify", mailer);
}
export async function verifyEmailToken(
  env: Env, token: unknown, now = Date.now(),
): Promise<boolean> {
  if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) return false;
  const store = getAuthStore(env);
  const hit = await store.consumeAuthToken("verify", await sha256Hex(token),
    new Date(now).toISOString());
  if (!hit) return false;
  await store.markEmailVerified(hit.userId, hit.email);
  return true;
}
// Precomputed-format dummy so unknown-email logins do the same PBKDF2 work.
const DUMMY_HASH = "pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
export class InvalidCredentials extends Error {}
export class EmailNotVerified extends Error {}
export async function loginEmail(
  env: Env, emailRaw: unknown, passwordRaw: unknown,
): Promise<{ user: User; sessionToken: string }> {
  const email = validateEmail(emailRaw);
  if (typeof passwordRaw !== "string" || !passwordRaw || passwordRaw.length > 128)
    throw new InvalidCredentials("Invalid email or password.");
  const store = getAuthStore(env);
  const cred = await store.credentialByEmail(email);
  const ok = await verifyPassword(passwordRaw, cred?.passwordHash ?? DUMMY_HASH);
  if (!cred || !ok) throw new InvalidCredentials("Invalid email or password.");
  if (!cred.emailVerified)
    throw new EmailNotVerified(
      "Verify your email first — use the link we sent, or request a new one.");
  const user = await store.userById(cred.userId);
  if (!user) throw new InvalidCredentials("Invalid email or password.");
  const sessionToken = randomHex(32);
  await store.createSession(user.id, await sha256Hex(sessionToken),
    new Date(Date.now() + SESSION_TTL_MS).toISOString());
  return { user, sessionToken };
}
export async function forgotPassword(
  env: Env, origin: string, emailRaw: unknown, mailer?: Mailer,
): Promise<void> {
  const email = validateEmail(emailRaw);
  const cred = await getAuthStore(env).credentialByEmail(email);
  if (cred?.emailVerified)
    await sendAuthLink(env, origin, cred.userId, email, "reset", mailer);
}
export async function resetPassword(
  env: Env, token: unknown, passwordRaw: unknown, now = Date.now(),
): Promise<boolean> {
  const password = validatePassword(passwordRaw);
  if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) return false;
  const store = getAuthStore(env);
  const hit = await store.consumeAuthToken("reset", await sha256Hex(token),
    new Date(now).toISOString());
  if (!hit) return false;
  await store.setCredential(hit.userId, hit.email,
    await hashPassword(password), true);
  await store.deleteUserSessions(hit.userId); // log out everywhere
  return true;
}
/** Logged-in user adds/changes email-password on the SAME account. */
export async function setPasswordForUser(
  env: Env, origin: string, user: User, passwordRaw: unknown,
  currentPasswordRaw?: unknown, emailRaw?: unknown, mailer?: Mailer,
): Promise<{ verificationRequired: boolean }> {
  const store = getAuthStore(env);
  const existing = await store.credentialForUser(user.id);
  const email = existing?.email ??
    validateEmail(emailRaw ?? user.email ?? "");
  const password = validatePassword(passwordRaw, email);
  if (existing) {
    const ok = typeof currentPasswordRaw === "string" &&
      await verifyPassword(currentPasswordRaw, existing.passwordHash);
    if (!ok) throw new InvalidCredentials("Current password is incorrect.");
  }
  const verified = existing?.emailVerified ||
    await store.hasVerifiedEmail(user.id, email);
  await store.setCredential(user.id, email, await hashPassword(password), verified);
  if (!verified)
    await sendAuthLink(env, origin, user.id, email, "verify", mailer);
  return { verificationRequired: !verified };
}

export const publicUser = (u: User) => ({
  id: u.id, provider: u.providers[0] ?? u.provider, providers: u.providers,
  githubConnected: u.providers.includes("github") || !!u.githubTokenEnc,
  googleConnected: u.providers.includes("google"),
  emailConnected: u.providers.includes("email"),
  email: u.email, name: u.name,
});
