import { describe, expect, it } from "vitest";

// No @types/node in this workspace (Worker types only); the Node
// builtins below exist at test runtime under Vitest.
// @ts-ignore - node:fs types not installed
import { readFileSync } from "node:fs";
// @ts-ignore - node:path types not installed
import { dirname, join } from "node:path";
// @ts-ignore - node:url types not installed
import { fileURLToPath } from "node:url";

// Regression guard for the 2026-12-10 self-audit false findings:
// auditing our own production URL returned homepage 404 + missing
// headers/meta because (1) Worker fetch() to a same-account
// workers.dev URL is short-circuited without the
// global_fetch_strictly_public compatibility flag, and (2) static
// assets bypass the Worker (run_worker_first only /api/*), so the
// Worker's SECURITY_HEADERS never applied to homepage HTML.
const webRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(webRoot, p), "utf8");

describe("self-audit config (wrangler flag + _headers + canonical)", () => {
  it("wrangler.toml sets global_fetch_strictly_public at top level and both envs", () => {
    const toml = read("wrangler.toml");
    const occurrences = toml.match(
      /compatibility_flags = \["global_fetch_strictly_public", "brotli_content_encoding"\]/g,
    );
    expect(occurrences).toHaveLength(3);
  });

  it("public/_headers carries the security headers for static assets", () => {
    const headers = read("public/_headers");
    expect(headers).toContain("/*");
    expect(headers).toContain("Content-Security-Policy: default-src 'self'");
    expect(headers).toContain(
      "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    );
    expect(headers).toContain("X-Content-Type-Options: nosniff");
    expect(headers).toContain("X-Frame-Options: DENY");
    expect(headers).toContain("Referrer-Policy: strict-origin-when-cross-origin");
    expect(headers).toContain("Permissions-Policy: camera=(), microphone=(), geolocation=()");
    expect(headers).toContain("Cross-Origin-Opener-Policy: same-origin");
  });

  it("homepage canonical points at production, not preview", () => {
    const html = read("public/index.html");
    expect(html).toContain(
      '<link rel="canonical" href="https://vibe-verdict.mr-adeen469.workers.dev/">',
    );
    expect(html).not.toContain("vibe-verdict-preview.mr-adeen469.workers.dev");
  });
});
