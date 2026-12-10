// Target guard: sandbox-only safety boundary for every runner in this package.
//
// Allowed by default (lexically): localhost / *.localhost, 127.0.0.0/8, ::1,
// RFC1918 private IPv4 (10/8, 172.16/12, 192.168/16), IPv6 ULA (fc00::/7),
// and single-label / *.local / *.internal / *.test hostnames (docker-compose
// service names and other private sandbox hosts).
//
// Anything else is refused unless the caller explicitly passes
// { sandbox: true }, which the caller must only do for a target it has itself
// verified is an isolated sandbox. This guard is lexical (no DNS — it must
// stay browser-compatible), so the real boundary is the sandbox network
// isolation around the runner; this is defence-in-depth against pointing a
// load/stress or probe runner at a public site by accident or by injection.

export class TargetRefusedError extends Error {
  constructor(message) {
    super(message);
    this.name = "TargetRefusedError";
    this.code = "TARGET_REFUSED";
  }
}

function parseIpv4(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  // Reject ambiguous leading-zero forms (e.g. 0177.0.0.1) outright.
  if (parts.some((p) => p.length > 1 && p.startsWith("0"))) return null;
  return nums;
}

function isPrivateIpv4([a, b]) {
  return (
    a === 127 || // loopback /8
    a === 10 || // RFC1918
    (a === 172 && b >= 16 && b <= 31) || // RFC1918
    (a === 192 && b === 168) // RFC1918
  );
}

function isPrivateIpv6(host) {
  const h = host.toLowerCase();
  if (h === "::1") return true; // loopback
  // ULA fc00::/7 => first hextet fcxx or fdxx.
  return /^f[cd][0-9a-f]{2}:/.test(h) || /^f[cd][0-9a-f]{2}$/.test(h);
}

/**
 * Classify a URL/hostname as a local/private sandbox target.
 * Returns { ok, reason, url? } — never throws.
 */
export function classifyTarget(rawUrl) {
  let url;
  try {
    url = new URL(String(rawUrl));
  } catch {
    return { ok: false, reason: `Not a valid URL: ${String(rawUrl).slice(0, 120)}` };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, reason: `Refused non-http(s) target protocol: ${url.protocol}` };
  }
  if (url.username || url.password) {
    return { ok: false, reason: "Refused target URL containing credentials." };
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (!host) return { ok: false, reason: "Target URL has no hostname." };
  // Cloud metadata endpoint: never a legitimate audit target, even though
  // it is link-local. Refuse even under an explicit sandbox flag (checked
  // in assertSandboxTarget via `hardRefuse`).
  if (host === "169.254.169.254" || host === "metadata.google.internal") {
    return { ok: false, hardRefuse: true, reason: `Refused cloud metadata host: ${host}` };
  }
  if (host === "localhost" || host.endsWith(".localhost")) {
    return { ok: true, url, reason: "localhost target" };
  }
  const ipv4 = parseIpv4(host);
  if (ipv4) {
    return isPrivateIpv4(ipv4)
      ? { ok: true, url, reason: "loopback/private IPv4 target" }
      : { ok: false, reason: `Refused public IPv4 target: ${host}` };
  }
  if (host.includes(":")) {
    return isPrivateIpv6(host)
      ? { ok: true, url, reason: "loopback/ULA IPv6 target" }
      : { ok: false, reason: `Refused public IPv6 target: ${host}` };
  }
  // Single-label names are docker-compose / container service names; they
  // cannot resolve on the public internet. .local/.internal/.test are
  // private/reserved namespaces.
  if (!host.includes(".") || /\.(local|internal|test)$/.test(host)) {
    return { ok: true, url, reason: "private sandbox hostname" };
  }
  return { ok: false, reason: `Refused non-localhost/public target: ${host}` };
}

export function isSandboxTarget(rawUrl) {
  return classifyTarget(rawUrl).ok;
}

/**
 * Return the parsed URL or throw TargetRefusedError.
 * opts.sandbox === true is the explicit flag for a caller-verified sandbox
 * whose hostname is not lexically private (e.g. a preview hostname). It
 * never overrides the metadata-host hard refusal or protocol checks.
 */
export function assertSandboxTarget(rawUrl, opts = {}) {
  const c = classifyTarget(rawUrl);
  if (c.ok) return c.url;
  if (opts.sandbox === true && !c.hardRefuse && c.reason.startsWith("Refused non-localhost")) {
    return new URL(String(rawUrl));
  }
  if (opts.sandbox === true && !c.hardRefuse && c.reason.startsWith("Refused public")) {
    return new URL(String(rawUrl));
  }
  throw new TargetRefusedError(
    `${c.reason}. Runners only target 127.0.0.1/localhost/private sandbox hosts ` +
      `by default; pass { sandbox: true } only for a target you have verified ` +
      `is an isolated sandbox.`,
  );
}
