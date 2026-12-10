import { assertPublicUrl, readCapped, safeFetch } from "./ssrf";
import { scoreCategories } from "./scoring";
import type { AuditReport, Finding } from "./types";

const WEIGHTS = { Security: 25, SEO: 8, Performance: 15, Accessibility: 10, Functional: 20 };
const MAX_PAGES = 20;

const attr = (html: string, re: RegExp) => html.match(re)?.[1]?.trim() ?? "";

export function analyzeHtml(html: string, pageUrl: string): Finding[] {
  const f: Finding[] = [];
  const add = (category: string, severity: Finding["severity"], title: string, evidence: string, fix: string) =>
    f.push({ category, severity, title, evidence, fix });

  const title = attr(html, /<title[^>]*>([^<]*)<\/title>/i);
  if (!title) add("SEO", "high", "Missing <title>", "No title tag found", "Add a unique title under 60 characters.");
  else if (title.length > 60) add("SEO", "low", "Title longer than 60 characters", `"${title.slice(0, 80)}" (${title.length})`, "Shorten the title to under 60 characters.");
  else add("SEO", "pass", "Title present", title, "");

  const desc = attr(html, /<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i)
    || attr(html, /<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i);
  if (!desc) add("SEO", "medium", "Missing meta description", "No description meta tag", "Add a description under 160 characters.");
  else add("SEO", "pass", "Meta description present", desc.slice(0, 120), "");

  if (!/<link[^>]+rel=["']canonical["']/i.test(html))
    add("SEO", "low", "Missing canonical link", "No rel=canonical", "Add a canonical URL to avoid duplicate-content issues.");
  if (!/property=["']og:title["']/i.test(html))
    add("SEO", "low", "Missing Open Graph tags", "No og:title", "Add og:title, og:description, og:image for sharing.");
  const h1 = (html.match(/<h1[\s>]/gi) ?? []).length;
  if (h1 === 0) add("SEO", "medium", "No H1 heading", "0 H1 tags", "Add exactly one H1 describing the page.");
  else if (h1 > 1) add("SEO", "low", "Multiple H1 headings", `${h1} H1 tags`, "Keep one H1 per page.");

  if (!/<html[^>]+lang=/i.test(html))
    add("Accessibility", "medium", "Missing lang attribute", "<html> has no lang", 'Add lang="en" (or your language) to <html>.');
  if (!/name=["']viewport["']/i.test(html))
    add("Accessibility", "medium", "Missing viewport meta", "No viewport tag", "Add a responsive viewport meta tag.");
  const imgs = html.match(/<img\b[^>]*>/gi) ?? [];
  const noAlt = imgs.filter((t) => !/\balt\s*=/i.test(t)).length;
  if (noAlt > 0) add("Accessibility", "medium", "Images without alt text", `${noAlt}/${imgs.length} images missing alt`, "Add descriptive alt text (or alt=\"\" for decorative images).");
  else if (imgs.length) add("Accessibility", "pass", "All images have alt attributes", `${imgs.length} images`, "");

  if (pageUrl.startsWith("https://")) {
    const mixed = html.match(/(?:src|href)=["']http:\/\//gi) ?? [];
    if (mixed.length) add("Security", "medium", "Mixed content", `${mixed.length} http:// resource references on an https page`, "Serve every resource over https.");
  }
  return f;
}

export function headerFindings(headers: Headers, finalUrl: string): Finding[] {
  const f: Finding[] = [];
  const add = (severity: Finding["severity"], title: string, evidence: string, fix: string) =>
    f.push({ category: "Security", severity, title, evidence, fix });
  if (!finalUrl.startsWith("https://"))
    add("critical", "Site not served over HTTPS", finalUrl, "Enable HTTPS and redirect http to https.");
  const checks: [string, string, Finding["severity"], string][] = [
    ["content-security-policy", "Content-Security-Policy", "medium", "Add a CSP header (start report-only, then enforce)."],
    ["strict-transport-security", "Strict-Transport-Security (HSTS)", "medium", "Add HSTS with max-age >= 31536000."],
    ["x-content-type-options", "X-Content-Type-Options", "low", "Set X-Content-Type-Options: nosniff."],
    ["referrer-policy", "Referrer-Policy", "low", "Set Referrer-Policy: strict-origin-when-cross-origin."],
  ];
  for (const [name, label, sev, fix] of checks) {
    if (headers.get(name)) add("pass", `${label} present`, headers.get(name)!.slice(0, 120), "");
    else add(sev, `Missing ${label}`, "Header not sent", fix);
  }
  if (!headers.get("x-frame-options") && !/frame-ancestors/i.test(headers.get("content-security-policy") ?? ""))
    add("low", "No clickjacking protection", "Neither X-Frame-Options nor CSP frame-ancestors", "Add frame-ancestors 'none' (or X-Frame-Options: DENY).");
  return f;
}


export function detectAuthWall(status: number, finalUrl: string, html: string, headers: Headers): string | null {
  let host = "";
  try { host = new URL(finalUrl).hostname; } catch { /* ignore */ }
  if (host.endsWith("cloudflareaccess.com")) return "Redirected to Cloudflare Access sign-in";
  if (headers.get("cf-access-domain") || headers.get("www-authenticate")) return "Authentication challenge header present";
  if (/cloudflare access|sign in to [^<]{0,80}cloudflare|log in to [^<]{0,80}cloudflare workers/i.test(html))
    return "Sign-in wall page detected (Cloudflare Access markers)";
  if (status === 401 || status === 403) return `HTTP ${status} — authentication/authorization required`;
  return null;
}


// Worker fetch() auto-decompresses bodies and can strip
// content-encoding (observed live 2026-12-10: own site sends
// Content-Encoding: br externally, yet HEAD/GET probes saw none), so
// compression is probed several ways, headers only, body cancelled:
//  1. HEAD with explicit Accept-Encoding
//  2. GET gzip-only (some runtimes/origins only expose gzip)
//  3. GET range request (bytes=0-0) with br/gzip — Cloudflare serves a
//     206 range of the ENCODED file with Content-Encoding intact when
//     the client explicitly accepts gzip/br (range-request docs), so
//     this observes compression even when full-body fetch decompresses.
// wrangler.toml also sets brotli_content_encoding explicitly (default
// since compat 2024-04-29) so br can be requested/observed at all.
const COMPRESSION_ENCODINGS = new Set(["gzip", "br", "deflate", "zstd"]);
export function isCompressedEncoding(enc: string | null): boolean {
  return (enc ?? "").toLowerCase().split(",").some((t) => COMPRESSION_ENCODINGS.has(t.trim()));
}
type ProbeFetcher = typeof safeFetch;
const PROBES: { label: string; method: string; headers: Record<string, string> }[] = [
  { label: "HEAD", method: "HEAD", headers: { "accept-encoding": "gzip, deflate, br" } },
  { label: "GET gzip", method: "GET", headers: { "accept-encoding": "gzip" } },
  { label: "GET range", method: "GET", headers: { "accept-encoding": "br, gzip", range: "bytes=0-0" } },
];
export async function probeCompression(url: string, fetcher: ProbeFetcher = safeFetch): Promise<Finding> {
  const base = { category: "Performance" };
  let lastError = "";
  let sawOkResponse = false;
  for (const probe of PROBES) {
    try {
      const r = await fetcher(url, { timeoutMs: 5000, method: probe.method, headers: probe.headers });
      const enc = r.response.headers.get("content-encoding");
      const status = r.response.status;
      await r.response.body?.cancel().catch(() => {});
      if (isCompressedEncoding(enc))
        return { ...base, severity: "pass", title: "Compression enabled", evidence: `content-encoding: ${enc} (${probe.label} probe)`, fix: "" };
      if (status === 405 || status === 501) { lastError = `${probe.label} not supported (HTTP ${status})`; continue; }
      if (status >= 400) { lastError = `Compression probe returned HTTP ${status}`; continue; }
      sawOkResponse = true;
      // No encoding on this probe: try the next probe shape before
      // reporting a finding (servers/runtimes differ per method).
    } catch (e) {
      lastError = e instanceof Error ? e.message : "fetch error";
    }
  }
  if (sawOkResponse)
    // Live-verified 2026-12-10: Worker fetch() decompresses the body and
    // strips content-encoding on HEAD, gzip-GET and range probes alike, so
    // a missing header here does NOT prove the site is uncompressed (our
    // own site sends br externally). Untested + reason, never a false low.
    return { ...base, severity: "untested", title: "Compression check untested",
      evidence: "content-encoding not observable from the Worker (fetch decompresses and strips the header on HEAD/GET/range probes), so compression cannot be verified here",
      fix: "Verify gzip/brotli via the local agent/Lighthouse or curl -I -H 'Accept-Encoding: gzip, br'; enable compression if it is genuinely absent." };
  return { ...base, severity: "untested", title: "Compression check untested",
    evidence: `Compression probe failed: ${lastError.slice(0, 120) || "unknown error"}`,
    fix: "Re-run the audit; if the probe keeps failing, verify gzip/brotli manually with curl -I -H 'Accept-Encoding: gzip, br'." };
}

export async function auditUrl(raw: string): Promise<AuditReport> {
  const start = assertPublicUrl(raw);
  const findings: Finding[] = [];
  const main = await safeFetch(start.toString());
  const html = await readCapped(main.response);
  const final = new URL(main.finalUrl);
  const wall = detectAuthWall(main.response.status, main.finalUrl, html, main.response.headers);
  if (wall) {
    return {
      kind: "url", target: main.finalUrl, phase: 1,
      scopeNote: `Blocked: ${wall}. The audit fetched a login wall, not the real page, so headers/SEO/accessibility/performance were not scored. Re-run on a public URL or after granting access.`,
      score: 0, verdict: "Blocked",
      categories: Object.entries(WEIGHTS).map(([name, weight]) => ({ name, weight, score: 0 })),
      findings: Object.keys(WEIGHTS).map((category) => ({
        category, severity: "untested" as const,
        title: `${category} checks blocked by login wall`,
        evidence: wall,
        fix: "Make the page publicly reachable for the audit, or grant the auditor access, then re-run.",
      })),
      limits: ["Login-walled pages are reported Blocked/Untested, never scored from the sign-in page"],
      generatedAt: new Date().toISOString(),
    };
  }

  if (main.response.status >= 400)
    findings.push({ category: "Functional", severity: "high", title: `Homepage returned HTTP ${main.response.status}`, evidence: main.finalUrl, fix: "Fix the server error / broken route." });
  findings.push(...headerFindings(main.response.headers, main.finalUrl));
  findings.push(...analyzeHtml(html, main.finalUrl));

  // Performance basics (fetch-based only; no Lighthouse in Phase 1)
  const perf = (severity: Finding["severity"], title: string, evidence: string, fix: string) =>
    findings.push({ category: "Performance", severity, title, evidence, fix });
  if (main.ms > 3000) perf("medium", "Slow first response", `${main.ms} ms`, "Reduce server response time (TTFB).");
  else perf("pass", "Response time OK", `${main.ms} ms`, "");
  const enc = main.response.headers.get("content-encoding");
  if (isCompressedEncoding(enc)) perf("pass", "Compression enabled", `content-encoding: ${enc}`, "");
  else findings.push(await probeCompression(main.finalUrl));
  if (!main.response.headers.get("cache-control"))
    perf("low", "No Cache-Control header", "cache-control missing", "Set cache headers for static assets.");

  // robots.txt + sitemap
  for (const [path, label] of [["/robots.txt", "robots.txt"], ["/sitemap.xml", "sitemap.xml"]] as const) {
    try {
      const r = await safeFetch(new URL(path, final).toString(), { timeoutMs: 5000 });
      await readCapped(r.response, 100_000);
      findings.push(r.response.status === 200
        ? { category: "SEO", severity: "pass", title: `${label} present`, evidence: path, fix: "" }
        : { category: "SEO", severity: "low", title: `${label} missing`, evidence: `HTTP ${r.response.status} for ${path}`, fix: `Publish a ${label}.` });
    } catch {
      findings.push({ category: "SEO", severity: "untested", title: `${label} check failed`, evidence: "Fetch error", fix: "" });
    }
  }

  // Same-origin link crawl, max 20 pages
  const links = new Set<string>();
  for (const m of html.matchAll(/href=["']([^"'#]+)["']/gi)) {
    try {
      const u = new URL(m[1], final);
      if (u.origin === final.origin && /^https?:$/.test(u.protocol)) links.add(u.toString());
    } catch { /* ignore malformed */ }
    if (links.size >= MAX_PAGES) break;
  }
  let broken = 0;
  const brokenList: string[] = [];
  for (const link of links) {
    try {
      const r = await safeFetch(link, { timeoutMs: 5000 });
      await readCapped(r.response, 50_000);
      if (r.response.status >= 400) { broken++; brokenList.push(`${link} (${r.response.status})`); }
    } catch { broken++; brokenList.push(`${link} (fetch error)`); }
  }
  findings.push(broken
    ? { category: "Functional", severity: "medium", title: "Broken internal links", evidence: brokenList.slice(0, 5).join("; "), fix: "Fix or remove broken links." }
    : { category: "Functional", severity: "pass", title: "No broken links in crawl", evidence: `${links.size} links checked (max ${MAX_PAGES})`, fix: "" });

  const { categories, score, verdict } = scoreCategories(findings, WEIGHTS);
  return {
    kind: "url", target: main.finalUrl, phase: 1,
    scopeNote: "Phase 1 fetch-based checks only (headers, HTTPS, SEO/meta, robots/sitemap, link crawl, mixed content, response time). No Lighthouse/browser tests yet — those arrive with the local agent in Phase 2.",
    score, verdict, categories, findings,
    limits: [`Link crawl capped at ${MAX_PAGES} pages`, "HTML capped at 2 MB", "10s fetch timeout"],
    generatedAt: new Date().toISOString(),
  };
}
