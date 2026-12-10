// Phase 2 agent pairing (plan v1.1): dashboard shows a 6-digit code valid
// 10 minutes; agent CLI claims it once and receives a long-lived token.
// Only SHA-256 hashes are stored. NOTE: in-memory per-isolate storage is a
// Phase 2 scaffold — production must move this to D1 (Phase 5) because
// Worker isolates are not shared. Codes/tokens are never logged.
const codes = new Map<string, { expires: number; claimed: boolean }>();
const tokenHashes = new Set<string>();

async function sha256(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function issuePairingCode(now = Date.now()): { code: string; expiresAt: string } {
  for (const [k, v] of codes) if (v.expires < now) codes.delete(k);
  let code = "";
  do {
    code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, "0");
  } while (codes.has(code));
  const expires = now + 10 * 60_000;
  codes.set(code, { expires, claimed: false });
  return { code, expiresAt: new Date(expires).toISOString() };
}

export async function claimPairingCode(code: string, now = Date.now()): Promise<string> {
  if (!/^\d{6}$/.test(code)) throw new Error("Invalid pairing code");
  const entry = codes.get(code);
  if (!entry || entry.claimed || entry.expires < now)
    throw new Error("Invalid or expired pairing code");
  entry.claimed = true;
  codes.delete(code);
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const token = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  tokenHashes.add(await sha256(token));
  return token;
}

export async function verifyAgentToken(token: string | null): Promise<boolean> {
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return false;
  return tokenHashes.has(await sha256(token));
}
