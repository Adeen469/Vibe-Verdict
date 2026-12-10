// Shared crypto helpers (WebCrypto only, no dependencies).
const enc = new TextEncoder();
const dec = new TextDecoder();

export const toHex = (b: Uint8Array) =>
  [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
export const randomHex = (bytes = 32) =>
  toHex(crypto.getRandomValues(new Uint8Array(bytes)));

export function base64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function fromBase64url(s: string): Uint8Array<ArrayBuffer> {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export async function sha256Hex(s: string): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));
}

/** PKCE (RFC 7636) S256 pair. */
export async function pkcePair(): Promise<{ verifier: string; challenge: string }> {
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(verifier));
  return { verifier, challenge: base64url(new Uint8Array(digest)) };
}

/** HMAC-SHA256 hex, keyed with APP_SECRET. Used to sign the OAuth state cookie. */
export async function hmacHex(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return toHex(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(data))));
}
export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// --- AES-GCM encryption at rest for the user's GitHub OAuth token ---------
// Key = SHA-256(APP_SECRET). Stored format: "v1.<iv b64url>.<ciphertext b64url>".
async function aesKey(appSecret: string): Promise<CryptoKey> {
  const raw = await crypto.subtle.digest("SHA-256", enc.encode(appSecret));
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false,
    ["encrypt", "decrypt"]);
}
export async function encryptSecret(appSecret: string, plain: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, await aesKey(appSecret), enc.encode(plain));
  return `v1.${base64url(iv)}.${base64url(new Uint8Array(ct))}`;
}
export async function decryptSecret(appSecret: string, stored: string): Promise<string | null> {
  try {
    const [v, iv, ct] = stored.split(".");
    if (v !== "v1" || !iv || !ct) return null;
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64url(iv) }, await aesKey(appSecret),
      fromBase64url(ct));
    return dec.decode(pt);
  } catch { return null; }
}

// --- Password hashing: PBKDF2-HMAC-SHA256 (WebCrypto, Workers-safe) -----
// 100k iterations is the strongest setting that stays within Workers CPU
// limits for a login request; unique 16-byte salt per password. Stored
// format: "pbkdf2-sha256$<iterations>$<salt b64url>$<hash b64url>".
export const PBKDF2_ITERATIONS = 100_000;
async function pbkdf2(password: string, salt: Uint8Array, iterations: number) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations },
    key, 256);
  return new Uint8Array(bits);
}
export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS);
  return `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${base64url(salt)}$${base64url(hash)}`;
}
export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [scheme, iterRaw, saltRaw, hashRaw] = stored.split("$");
  const iterations = Number(iterRaw);
  if (scheme !== "pbkdf2-sha256" || !Number.isInteger(iterations) ||
      iterations < 1 || iterations > 1_000_000 || !saltRaw || !hashRaw)
    return false;
  try {
    const actual = base64url(await pbkdf2(password, fromBase64url(saltRaw), iterations));
    return timingSafeEqual(actual, hashRaw);
  } catch { return false; }
}
