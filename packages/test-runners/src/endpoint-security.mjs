// Endpoint security checks against a sandbox base URL (Phase 3).
//
// Checks: security headers, CORS wildcard/reflection, unauthenticated access
// probe of (supplied or default) protected-looking endpoints, and invalid-
// input handling (malformed JSON must not 5xx or be silently accepted).
//
// Findings match the Phase 1 shape used by apps/web:
//   { category, severity, title, evidence, fix }
// severity: critical | high | medium | low | pass | untested
// An "untested" finding always carries the reason in its evidence — a check
// that could not run is never reported as a pass.

import { assertSandboxTarget } from "./target-guard.mjs";

export const MAX_ENDPOINTS = 200;
export const MAX_INVALID_INPUT_PROBES = 50;
const CATEGORY = "Endpoint Security";
const PROBE_ORIGIN = "https://vibe-verdict-probe.invalid";

export const DEFAULT_PROTECTED_ENDPOINTS = [
  "/api/me",
  "/api/profile",
  "/api/admin",
  "/api/users",
  "/api/private",
  "/admin",
];

const finding = (severity, title, evidence, fix = "") => ({
  category: CATEGORY,
  severity,
  title,
  evidence: String(evidence).slice(0, 500),
  fix,
});

function normalizeEndpoints(endpoints, base) {
  const seen = new Set();
  const out = [];
  let crossOriginSkipped = 0;
  for (const e of endpoints ?? []) {
    const raw = typeof e === "string" ? e : e?.path ?? e?.url;
    if (!raw) continue;
    let u;
    try {
      u = new URL(raw, base);
    } catch {
      continue;
    }
    if (u.origin !== base.origin) {
      crossOriginSkipped++;
      continue; // never probe off-sandbox, even if handed such an endpoint
    }
    const path = u.pathname + u.search;
    if (seen.has(path)) continue;
    seen.add(path);
    out.push({
      path,
      method: (typeof e === "object" && e?.method ? String(e.method) : "GET").toUpperCase(),
      sensitive: Boolean(typeof e === "object" && (e?.sensitive || e?.protected)),
    });
  }
  return { endpoints: out, crossOriginSkipped };
}

async function probe(fetchImpl, url, init, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { redirect: "manual", ...init, signal: ctrl.signal });
    let body = "";
    try {
      body = typeof res.text === "function" ? (await res.text()).slice(0, 4000) : "";
    } catch {
      body = "";
    }
    return { res, body };
  } finally {
    clearTimeout(timer);
  }
}

const header = (res, name) =>
  typeof res.headers?.get === "function" ? res.headers.get(name) : null;

function headerFindings(res, base) {
  const out = [];
  const checks = [
    ["content-security-policy", "medium", "Missing Content-Security-Policy header",
      "Add a CSP (start with default-src 'self') to limit XSS impact."],
    ["x-content-type-options", "low", "Missing X-Content-Type-Options: nosniff",
      "Send X-Content-Type-Options: nosniff on every response."],
    ["referrer-policy", "low", "Missing Referrer-Policy header",
      "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter)."],
    ["permissions-policy", "low", "Missing Permissions-Policy header",
      "Send a Permissions-Policy disabling unused browser features."],
  ];
  for (const [name, severity, title, fix] of checks) {
    if (!header(res, name)) out.push(finding(severity, title, `GET / response has no ${name}`, fix));
  }
  const csp = header(res, "content-security-policy") ?? "";
  if (!header(res, "x-frame-options") && !/frame-ancestors/i.test(csp)) {
    out.push(finding("medium", "No clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
      "GET / has neither header", "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none')."));
  }
  if (/unsafe-inline/i.test(csp) && /script-src/i.test(csp)) {
    out.push(finding("medium", "CSP allows unsafe-inline scripts",
      csp.slice(0, 200), "Remove 'unsafe-inline' from script-src; use nonces/hashes."));
  }
  if (base.protocol === "https:") {
    if (!header(res, "strict-transport-security")) {
      out.push(finding("medium", "Missing Strict-Transport-Security header",
        "HTTPS response has no HSTS", "Send Strict-Transport-Security: max-age=31536000; includeSubDomains."));
    }
  } else {
    out.push(finding("untested", "HSTS not checked",
      "Untested because the sandbox target is http:// — HSTS only applies over HTTPS; verify on the deployed HTTPS URL.",
      ""));
  }
  if (out.every((f) => f.severity === "untested")) {
    out.push(finding("pass", "Security headers present", "GET / carries the checked security headers"));
  }
  return out;
}

async function corsFindings(fetchImpl, base, timeoutMs) {
  let res;
  try {
    ({ res } = await probe(fetchImpl, new URL("/", base), {
      method: "GET",
      headers: { Origin: PROBE_ORIGIN },
    }, timeoutMs));
  } catch (err) {
    return [finding("untested", "CORS check could not run",
      `Untested because the CORS probe request failed: ${err?.message ?? err}`, "")];
  }
  const acao = header(res, "access-control-allow-origin");
  const acac = (header(res, "access-control-allow-credentials") ?? "").toLowerCase() === "true";
  if (!acao) {
    return [finding("pass", "No permissive CORS policy",
      `Response to Origin: ${PROBE_ORIGIN} has no Access-Control-Allow-Origin`)];
  }
  if (acao === "*") {
    return [finding(acac ? "critical" : "medium",
      acac ? "CORS wildcard with credentials" : "CORS wildcard (Access-Control-Allow-Origin: *)",
      `ACAO: *${acac ? ", Access-Control-Allow-Credentials: true" : ""} for Origin: ${PROBE_ORIGIN}`,
      "Allow only your own origins; never combine * with credentials.")];
  }
  if (acao === PROBE_ORIGIN) {
    return [finding(acac ? "critical" : "high",
      "CORS reflects arbitrary origins" + (acac ? " with credentials" : ""),
      `ACAO reflected ${PROBE_ORIGIN}${acac ? " with credentials allowed" : ""}`,
      "Reflect only an explicit allowlist of your own origins.")];
  }
  return [finding("pass", "CORS restricted to specific origins", `ACAO: ${acao}`)];
}

const looksLikeLogin = (body) => /log ?in|sign ?in|password|unauthorized/i.test(body);

async function unauthFindings(fetchImpl, base, endpoints, timeoutMs) {
  const out = [];
  let protectedCount = 0;
  let notFound = [];
  for (const ep of endpoints) {
    let res, body;
    try {
      ({ res, body } = await probe(fetchImpl, new URL(ep.path, base), { method: "GET" }, timeoutMs));
    } catch (err) {
      out.push(finding("untested", `Unauthenticated probe failed for ${ep.path}`,
        `Untested because the request failed: ${err?.message ?? err}`, ""));
      continue;
    }
    const status = res.status;
    if (status === 401 || status === 403) { protectedCount++; continue; }
    if (status >= 300 && status < 400) {
      const loc = header(res, "location") ?? "";
      if (/login|sign-?in|auth/i.test(loc)) { protectedCount++; continue; }
      out.push(finding("low", `Unauthenticated ${ep.path} redirects elsewhere`,
        `HTTP ${status} -> ${loc || "(no Location)"}`,
        "Confirm this redirect does not expose protected data."));
      continue;
    }
    if (status === 404 || status === 405) { notFound.push(ep.path); continue; }
    if (status >= 500) {
      out.push(finding("medium", `Unauthenticated ${ep.path} returns HTTP ${status}`,
        "Server error instead of 401/403", "Return 401/403 for unauthenticated requests; fix the server error."));
      continue;
    }
    if (status === 200) {
      if (looksLikeLogin(body)) { protectedCount++; continue; }
      const isJson = /json/i.test(header(res, "content-type") ?? "") || /^\s*[[{]/.test(body);
      const adminish = /admin/i.test(ep.path) || ep.sensitive;
      out.push(finding(
        isJson ? (adminish ? "critical" : "high") : "medium",
        `Unauthenticated access to ${ep.path}`,
        `GET ${ep.path} with no credentials returned HTTP 200${isJson ? " with a JSON body" : " (HTML — may be an SPA/login shell; verify manually)"}`,
        "Require authentication (and authorization) server-side; return 401/403 when unauthenticated."));
      continue;
    }
    out.push(finding("low", `Unauthenticated ${ep.path} returned HTTP ${status}`,
      "Unexpected status for an unauthenticated probe", "Confirm protected endpoints return 401/403 unauthenticated."));
  }
  if (protectedCount > 0) {
    out.push(finding("pass", "Protected endpoints reject unauthenticated requests",
      `${protectedCount} endpoint(s) returned 401/403, a login redirect, or a login page`));
  }
  if (notFound.length > 0) {
    out.push(finding("untested", "Some probed endpoints do not exist",
      `Untested because these returned 404/405 (route absent, so auth could not be verified): ${notFound.slice(0, 10).join(", ")}`,
      ""));
  }
  return out;
}

async function invalidInputFindings(fetchImpl, base, endpoints, timeoutMs) {
  // Probe API-like or write-method endpoints with malformed JSON. Capped
  // separately so a 200-endpoint list cannot turn into 200 write probes.
  const targets = endpoints
    .filter((ep) => ep.path.startsWith("/api/") || !["GET", "HEAD"].includes(ep.method))
    .slice(0, MAX_INVALID_INPUT_PROBES);
  if (targets.length === 0) {
    return [finding("untested", "Invalid-input handling not checked",
      "Untested because no API/write endpoints were supplied to send malformed input to.", "")];
  }
  const out = [];
  let handled = 0;
  for (const ep of targets) {
    let res;
    try {
      ({ res } = await probe(fetchImpl, new URL(ep.path, base), {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{not valid json",
      }, timeoutMs));
    } catch (err) {
      out.push(finding("untested", `Invalid-input probe failed for ${ep.path}`,
        `Untested because the request failed: ${err?.message ?? err}`, ""));
      continue;
    }
    if (res.status >= 500) {
      out.push(finding("high", `Malformed input crashes ${ep.path}`,
        `POST ${ep.path} with malformed JSON returned HTTP ${res.status}`,
        "Validate/parse input defensively and return 400 for malformed bodies."));
    } else if (res.status === 200 || res.status === 201) {
      out.push(finding("medium", `Malformed input accepted by ${ep.path}`,
        `POST ${ep.path} with malformed JSON returned HTTP ${res.status}`,
        "Reject malformed bodies with 400 and validate fields server-side."));
    } else {
      handled++; // 400/401/403/404/405/415/422 etc. = handled without crashing
    }
  }
  if (handled > 0) {
    out.push(finding("pass", "Malformed input handled without server errors",
      `${handled} endpoint(s) rejected malformed JSON with a 4xx response`));
  }
  return out;
}

/**
 * Run endpoint security checks.
 * @param {object} opts
 * @param {string} opts.baseUrl sandbox base URL (guarded; see target-guard)
 * @param {Array<string|{path:string,method?:string,sensitive?:boolean}>} [opts.endpoints]
 *        Defaults to common protected paths. Hard-capped at 200.
 * @param {boolean} [opts.sandbox] explicit verified-sandbox flag for non-private hosts
 * @param {Function} [opts.fetchImpl] injectable fetch (tests)
 * @param {number} [opts.timeoutMs]
 * @returns {Promise<{findings:object[], endpointsRequested:number,
 *   endpointsChecked:number, capped:boolean, crossOriginSkipped:number}>}
 */
export async function runEndpointSecurity(opts = {}) {
  const base = assertSandboxTarget(opts.baseUrl, { sandbox: opts.sandbox === true });
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") throw new TypeError("fetch is not available; pass fetchImpl");
  const timeoutMs = Math.min(Math.max(opts.timeoutMs ?? 5000, 100), 30000);

  const supplied = opts.endpoints?.length ? opts.endpoints : DEFAULT_PROTECTED_ENDPOINTS;
  const { endpoints: all, crossOriginSkipped } = normalizeEndpoints(supplied, base);
  const endpoints = all.slice(0, MAX_ENDPOINTS);
  const capped = all.length > MAX_ENDPOINTS;

  const findings = [];
  try {
    const { res } = await probe(fetchImpl, new URL("/", base), { method: "GET" }, timeoutMs);
    findings.push(...headerFindings(res, base));
  } catch (err) {
    findings.push(finding("untested", "Security headers not checked",
      `Untested because GET / failed: ${err?.message ?? err}`, ""));
  }
  findings.push(...await corsFindings(fetchImpl, base, timeoutMs));
  findings.push(...await unauthFindings(fetchImpl, base, endpoints, timeoutMs));
  findings.push(...await invalidInputFindings(fetchImpl, base, endpoints, timeoutMs));
  if (capped) {
    findings.push(finding("untested", "Endpoint list capped",
      `Untested because only the first ${MAX_ENDPOINTS} of ${all.length} endpoints were probed (hard cap).`,
      ""));
  }
  if (crossOriginSkipped > 0) {
    findings.push(finding("untested", "Cross-origin endpoints skipped",
      `Untested because ${crossOriginSkipped} endpoint(s) pointed off the sandbox origin and were not probed.`,
      ""));
  }
  return {
    findings,
    endpointsRequested: all.length,
    endpointsChecked: endpoints.length,
    capped,
    crossOriginSkipped,
  };
}
