// SSRF guard. Workers cannot pin DNS resolution, so we block every
// hostname/IP form that can name a private target and re-validate each
// redirect hop. Cloudflare's fetch additionally refuses private origins.
const BLOCKED_SUFFIXES = [".local", ".internal", ".intranet", ".home", ".corp", ".lan"];
const BLOCKED_HOSTS = new Set([
  "localhost", "metadata.google.internal", "metadata", "instance-data",
]);

function ipv4Parts(host: string): number[] | null {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  return parts.every((n) => n <= 255) ? parts : null;
}

export function isPrivateIpv4(p: number[]): boolean {
  const [a, b] = p;
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||               // link-local / cloud metadata
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||     // CGNAT
    (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) ||
    a >= 224                                   // multicast / reserved
  );
}

export function assertPublicUrl(raw: string): URL {
  let url: URL;
  try { url = new URL(raw); } catch { throw new Error("Invalid URL"); }
  if (url.protocol !== "http:" && url.protocol !== "https:")
    throw new Error("Only http/https URLs are allowed");
  if (url.username || url.password)
    throw new Error("URLs with embedded credentials are not allowed");
  if (url.port && url.port !== "80" && url.port !== "443")
    throw new Error("Only ports 80 and 443 are allowed");
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || BLOCKED_HOSTS.has(host) || BLOCKED_SUFFIXES.some((s) => host.endsWith(s)))
    throw new Error("That host is not allowed");
  const v4 = ipv4Parts(host);
  if (v4) {
    if (isPrivateIpv4(v4)) throw new Error("Private/reserved IP addresses are not allowed");
  } else if (host.includes(":")) {
    // IPv6 literal: allow ONLY global unicast 2000::/3 (first hextet
    // 2000-3fff), excluding documentation 2001:db8::/32. This blocks
    // loopback, link/site-local, unique-local, multicast, NAT64,
    // benchmarking and IPv4-mapped forms in any notation.
    const h = host.replace(/^\[|\]$/g, "");
    const first = h.split(":")[0];
    const firstVal = first === "" ? 0 : parseInt(first, 16);
    if (!(firstVal >= 0x2000 && firstVal <= 0x3fff) || h.startsWith("2001:db8:") || h === "2001:db8::")
      throw new Error("Private/reserved IP addresses are not allowed");
  } else if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    throw new Error("Numeric hostnames are not allowed");
  } else if (!host.includes(".")) {
    throw new Error("A public hostname is required");
  }
  return url;
}

export interface FetchResult {
  response: Response;
  finalUrl: string;
  redirects: number;
  ms: number;
}

/** Fetch with manual redirects; every hop is SSRF-validated. */
export async function safeFetch(
  raw: string,
  opts: { timeoutMs?: number; maxRedirects?: number; method?: string; headers?: Record<string, string> } = {},
): Promise<FetchResult> {
  const timeoutMs = opts.timeoutMs ?? 10_000;
  const maxRedirects = opts.maxRedirects ?? 5;
  let current = assertPublicUrl(raw).toString();
  const start = Date.now();
  const deadline = start + timeoutMs; // total budget across all hops
  for (let hop = 0; ; hop++) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error("Fetch timed out");
    const res = await fetch(current, {
      method: opts.method ?? "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(remaining),
      headers: { "user-agent": "VibeVerdict-Phase1-Audit/0.1 (+fetch-based checks)", ...opts.headers },
    });
    const loc = res.headers.get("location");
    if ([301, 302, 303, 307, 308].includes(res.status) && loc) {
      if (hop >= maxRedirects) throw new Error("Too many redirects");
      await res.body?.cancel().catch(() => {});
      current = assertPublicUrl(new URL(loc, current).toString()).toString();
      continue;
    }
    return { response: res, finalUrl: current, redirects: hop, ms: Date.now() - start };
  }
}

/** Read a response body with a hard byte cap. */
export async function readCapped(res: Response, cap = 2_000_000): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > cap) { await reader.cancel(); break; }
    chunks.push(value);
  }
  const buf = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return new TextDecoder().decode(buf);
}
