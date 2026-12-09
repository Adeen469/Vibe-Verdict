import { describe, expect, it } from "vitest";
import { assertPublicUrl, isPrivateIpv4 } from "../src/ssrf";
import { analyzeHtml, headerFindings } from "../src/url-audit";
import { parseRepo } from "../src/repo-audit";
import { parseAuditRequest } from "../src/index";
import { scoreCategories } from "../src/scoring";
import { allowRequest } from "../src/rate-limit";

describe("SSRF guard", () => {
  it("allows public https", () => {
    expect(assertPublicUrl("https://example.com/path").hostname).toBe("example.com");
  });
  it.each([
    "http://localhost/admin", "http://127.0.0.1/", "http://10.0.0.5/",
    "http://172.16.0.1/", "http://192.168.1.1/", "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/", "http://[fd00::1]/", "http://metadata.google.internal/",
    "ftp://example.com/", "https://user:pass@example.com/", "https://example.com:8443/",
    "http://2130706433/", "http://intranet/",
  ])("blocks %s", (u) => expect(() => assertPublicUrl(u)).toThrow());
  it("classifies private IPv4", () => {
    expect(isPrivateIpv4([8, 8, 8, 8])).toBe(false);
    expect(isPrivateIpv4([100, 64, 0, 1])).toBe(true);
  });
});

describe("validation", () => {
  it("accepts exact shape", () =>
    expect(parseAuditRequest({ kind: "url", target: " https://example.com " }))
      .toEqual({ kind: "url", target: "https://example.com" }));
  it.each([{ kind: "url" }, { kind: "x", target: "a" }, { kind: "url", target: "a", extra: 1 },
            { kind: "url", target: 5 }, null, []])
    ("rejects %j", (b) => expect(() => parseAuditRequest(b)).toThrow());
});

describe("html + header checks", () => {
  it("flags missing title/meta/h1/alt/lang", () => {
    const f = analyzeHtml('<html><body><img src="x.png"></body></html>', "https://example.com/");
    const titles = f.map((x) => x.title);
    expect(titles).toContain("Missing <title>");
    expect(titles).toContain("Images without alt text");
    expect(titles).toContain("Missing lang attribute");
  });
  it("flags mixed content and missing headers", () => {
    const f = analyzeHtml('<html lang="en"><head><title>T</title></head><body><h1>x</h1><img src="http://a.example/x.png" alt="x"></body></html>', "https://example.com/");
    expect(f.some((x) => x.title === "Mixed content")).toBe(true);
    const h = headerFindings(new Headers(), "http://example.com/");
    expect(h.some((x) => x.severity === "critical")).toBe(true);
    expect(h.some((x) => x.title.includes("Content-Security-Policy"))).toBe(true);
  });
});

describe("repo parsing + scoring + rate limit", () => {
  it("parses repo forms", () => {
    expect(parseRepo("Adeen469/Vibe-Verdict")).toEqual({ owner: "Adeen469", repo: "Vibe-Verdict" });
    expect(parseRepo("https://github.com/Adeen469/Vibe-Verdict.git").repo).toBe("Vibe-Verdict");
    expect(() => parseRepo("not a repo")).toThrow();
  });
  it("critical forces Do Not Launch", () => {
    const r = scoreCategories(
      [{ category: "Security", severity: "critical", title: "x", evidence: "", fix: "" }],
      { Security: 25, SEO: 8 });
    expect(r.verdict).toBe("Do Not Launch");
  });
  it("rate limits after burst", () => {
    const ip = "203.0.113.9";
    for (let i = 0; i < 10; i++) expect(allowRequest(ip, 1_000_000).ok).toBe(true);
    expect(allowRequest(ip, 1_000_000).ok).toBe(false);
  });
});
