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
import { getStore, newId } from "../src/store";

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  worker.fetch(new Request(`http://x${path}`, { method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body) }), {} as never);

describe("legacy sandbox jobs (website creation removed in pivot)", () => {
  it("POST /api/jobs is 410; claim -> progress -> result -> done still works for legacy start mode", async () => {
    expect((await post("/api/jobs", { kind: "repo", target: "Adeen469/Vibe-Verdict" })).status).toBe(410);
    const job = { id: newId(), kind: "repo", target: "Adeen469/Vibe-Verdict",
      status: "queued" as const, result: null, createdAt: new Date().toISOString(),
      claimedAt: null, finishedAt: null };
    await getStore({} as never).createJob(job);
    const { id } = job;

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
    const job2 = await got.json() as { status: string; result: { summary: string } };
    expect(job2.status).toBe("done");
    expect(JSON.stringify(job2)).not.toContain(secret);
    expect(job2).not.toHaveProperty("userId");
  });

  it("sanitizeJobResult caps findings and rejects bad shape", () => {
    expect(() => sanitizeJobResult({ ok: true, result: "x" })).toThrow();
    const many = Array.from({ length: 150 }, () => ({ title: "t" }));
    const out = sanitizeJobResult({ ok: false, result: { findings: many } });
    expect(out.result.findings).toHaveLength(100);
    expect(out.result.status).toBe("failed");
  });

  it("landing has no audit/sandbox forms; has splash, download, login + audit commands", () => {
    const html = readFileSync(join(webRoot, "public/index.html"), "utf8");
    expect(html).not.toContain('id="audit-form"');
    expect(html).not.toContain('id="sandbox-form"');
    expect(html).not.toContain('id="tab-url"');
    expect(html).not.toContain("Run audit checks");
    expect(html).not.toContain("Start complete sandbox audit");
    expect(html).toContain('id="splash"');
    expect(html).toContain("Audit before you launch");
    expect(html).toContain("vibe-agent.cmd login");
    expect(html).toContain("vibe-agent.cmd audit owner/repo");
    expect(html).toContain("/downloads/vibe-agent.zip");
    expect(html).toContain("older polling mode");
    expect(html).toContain('id="auth-card"');
    expect(html).toContain('id="pair-code-btn"');
  });
});
