import { describe, expect, it } from "vitest";
import { isCompressedEncoding, probeCompression } from "../src/url-audit";
import type { FetchResult } from "../src/ssrf";

const result = (status: number, enc?: string): FetchResult => ({
  response: new Response(null, { status, headers: enc ? { "content-encoding": enc } : {} }),
  finalUrl: "https://example.com/", redirects: 0, ms: 1,
});

describe("compression probe", () => {
  it("recognizes compressed encodings on main response", () => {
    expect(isCompressedEncoding("br")).toBe(true);
    expect(isCompressedEncoding("gzip")).toBe(true);
    expect(isCompressedEncoding("identity")).toBe(false);
    expect(isCompressedEncoding(null)).toBe(false);
  });
  it("passes when probe returns content-encoding, sending Accept-Encoding", async () => {
    let seen: unknown;
    const f = await probeCompression("https://example.com/", async (_u, opts) => { seen = opts; return result(200, "br"); });
    expect(f.severity).toBe("pass");
    expect((seen as { headers: Record<string, string> }).headers["accept-encoding"]).toContain("br");
  });
  it("untested+reason (not low) when probes cannot observe the header", async () => {
    // Worker fetch strips content-encoding; absence is not proof of no
    // compression (live-verified against our own br-serving site).
    const f = await probeCompression("https://example.com/", async () => result(200));
    expect(f.severity).toBe("untested");
    expect(f.title).toBe("Compression check untested");
    expect(f.evidence).toContain("cannot be verified");
    expect(f.fix).toContain("agent/Lighthouse");
  });
  it("passes via range probe when HEAD/GET expose no encoding", async () => {
    const f = await probeCompression("https://example.com/", async (_u, opts) =>
      opts?.headers?.range ? result(206, "br") : result(200));
    expect(f.severity).toBe("pass");
    expect(f.evidence).toContain("range");
  });
  it("passes via gzip-only GET probe", async () => {
    const f = await probeCompression("https://example.com/", async (_u, opts) =>
      opts?.headers?.["accept-encoding"] === "gzip" ? result(200, "gzip") : result(200));
    expect(f.severity).toBe("pass");
  });
  it("falls back to GET when HEAD unsupported", async () => {
    const f = await probeCompression("https://example.com/", async (_u, opts) =>
      opts?.method === "HEAD" ? result(405) : result(200, "gzip"));
    expect(f.severity).toBe("pass");
  });
  it("marks untested with reason when probe fails", async () => {
    const f = await probeCompression("https://example.com/", async () => { throw new Error("Fetch timed out"); });
    expect(f.severity).toBe("untested");
    expect(f.evidence).toContain("Fetch timed out");
  });
});
