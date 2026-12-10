import { describe, expect, it } from "vitest";
// @ts-ignore - node types not installed
import { readFileSync } from "node:fs";
// @ts-ignore - node types not installed
import { dirname, join } from "node:path";
// @ts-ignore - node types not installed
import { fileURLToPath } from "node:url";
const webRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
import worker, { sanitizeJobResult } from "../src/index";
import { issuePairingCode, claimPairingCode } from "../src/agent-pairing";

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  worker.fetch(new Request(`http://x${path}`, { method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body) }), {} as never);

describe("sandbox jobs", () => {
  it("repo-only, normalized target, claim -> progress -> result -> done", async () => {
    expect((await post("/api/jobs", { kind: "url", target: "https://x.example" })).status).toBe(400);
    expect((await post("/api/jobs", { kind: "repo", target: "not-a-repo" })).status).toBe(400);
    const created = await post("/api/jobs",
      { kind: "repo", target: "https://github.com/Adeen469/Vibe-Verdict" });
    expect(created.status).toBe(202);
    const { id, target } = await created.json() as { id: string; target: string };
    expect(target).toBe("Adeen469/Vibe-Verdict");

    const token = await claimPairingCode(issuePairingCode().code);
    const auth = { authorization: `Bearer ${token}` };
    const claimed = await (await post("/api/agent/jobs/claim", {}, auth)).json() as
      { job: { id: string; target: string } };
    expect(claimed.job.id).toBe(id);
    expect((await post(`/api/agent/jobs/${id}/progress`, { stage: "testing" }, auth)).status).toBe(200);
    expect((await post(`/api/agent/jobs/${id}/progress`, { stage: "evil" }, auth)).status).toBe(400);

    const secret = "ghp_" + "a".repeat(36);
    const res = await post(`/api/agent/jobs/${id}/result`,
      { ok: true, result: { status: "done", summary: `done ${secret}`,
        findings: [{ category: "Functional", severity: "pass", title: "up",
          evidence: secret, fix: "" }] } }, auth);
    expect(res.status).toBe(200);
    const got = await worker.fetch(new Request(`http://x/api/jobs/${id}`), {} as never);
    const job = await got.json() as { status: string; result: { summary: string } };
    expect(job.status).toBe("done");
    expect(JSON.stringify(job)).not.toContain(secret);
    expect(job).not.toHaveProperty("userId");
  });

  it("sanitizeJobResult caps findings and rejects bad shape", () => {
    expect(() => sanitizeJobResult({ ok: true, result: "x" })).toThrow();
    const many = Array.from({ length: 150 }, () => ({ title: "t" }));
    const out = sanitizeJobResult({ ok: false, result: { findings: many } });
    expect(out.result.findings).toHaveLength(100);
    expect(out.result.status).toBe("failed");
  });

  it("landing has sandbox form + start instruction", () => {
    const html = readFileSync(join(webRoot, "public/index.html"), "utf8");
    expect(html).toContain('id="sandbox-form"');
    expect(html).toContain("vibe-agent.cmd start");
    expect(html).toContain("Start complete sandbox audit");
  });
});
