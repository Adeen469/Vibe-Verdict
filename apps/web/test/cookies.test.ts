import { describe, expect, it } from "vitest";

// No @types/node in this workspace (Worker types only).
// @ts-ignore - node:fs types not installed
import { readFileSync } from "node:fs";
// @ts-ignore - node:path types not installed
import { dirname, join } from "node:path";
// @ts-ignore - node:url types not installed
import { fileURLToPath } from "node:url";

const webRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(webRoot, p), "utf8");

describe("cookie consent banner", () => {
  it("loads on all pages with a footer Cookie settings control", () => {
    for (const page of ["index.html", "privacy.html", "terms.html"]) {
      const html = read(`public/${page}`);
      expect(html).toContain('<script src="/cookies.js?v=2"></script>');
      expect(html).toContain("data-cookie-settings");
      // Privacy/Terms stay out of the navbar.
      const nav = html.split('class="primary-nav"')[1].split("</nav>")[0];
      expect(nav).not.toContain("Privacy");
      expect(nav).not.toContain("Terms");
    }
  });

  it("offers Accept essential / Reject non-essential, both essential-only, 180 days", () => {
    const js = read("public/cookies.js");
    expect(js).toContain('["Accept essential", "rejected"]');
    expect(js).toContain('["Reject non-essential", "rejected"]');
    expect(js).not.toContain("Accept non-essential");
    expect(js).toContain("vv_cookie_consent");
    expect(js).toContain("180 * 24 * 60 * 60");
    expect(js).toContain("SameSite=Lax");
    expect(js).toContain("window.vvCookieConsent");
    expect(js).toContain('aria-label", "Cookie consent"');
  });

  it("privacy page describes cookies honestly (no trackers today)", () => {
    const privacy = read("public/privacy.html");
    expect(privacy).toContain("<h2>Cookies</h2>");
    expect(privacy).toContain("both keep non-essential cookies off");
    expect(privacy).toContain("do not run analytics");
  });
});
