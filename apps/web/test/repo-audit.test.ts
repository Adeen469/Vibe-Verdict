import { describe, expect, it } from "vitest";
import { auditRepo, MAX_REPO_FILE_FETCHES } from "../src/repo-audit";

describe("repo audit subrequest cap", () => {
  it("large tree: total GitHub fetches stay safely under Workers Free limit", async () => {
    let calls = 0; const contentPaths: string[] = [];
    const tree = [
      { path: "package.json", type: "blob" }, { path: ".gitignore", type: "blob" },
      { path: "README.md", type: "blob" }, { path: "LICENSE", type: "blob" },
      ...Array.from({ length: 500 }, (_, i) => ({ path: `src/file${i}.ts`, type: "blob" })),
    ];
    const fetchImpl = (async (input: string | URL) => {
      calls++; const u = String(input);
      if (u.endsWith("/repos/me/big")) return Response.json({ default_branch: "main", private: false });
      if (u.includes("/git/trees/")) return Response.json({ tree });
      if (u.includes("/contents/")) {
        contentPaths.push(decodeURIComponent(u.split("/contents/")[1]));
        const body = u.includes("package.json") ? JSON.stringify({ scripts: { test: "vitest" } })
          : u.includes(".gitignore") ? ".env*\n" : "export const x = 1;\n";
        return Response.json({ content: btoa(body), size: body.length });
      }
      return new Response("{}", { status: 404 });
    }) as typeof fetch;
    const report = await auditRepo("me/big", {}, { fetchImpl });
    // 2 (meta+tree) + capped content fetches; plus Turnstile/KV/D1 in the
    // real request still leaves headroom under the 50 subrequest ceiling.
    expect(contentPaths.length).toBeLessThanOrEqual(MAX_REPO_FILE_FETCHES);
    expect(calls).toBeLessThanOrEqual(2 + MAX_REPO_FILE_FETCHES);
    expect(contentPaths).toContain("package.json");
    expect(contentPaths).toContain(".gitignore");
    expect(report.limits.join(" ")).toMatch(/Sampled audit/);
  });
});
