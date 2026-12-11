import { describe, expect, it } from "vitest";
import { MemoryStore, RETENTION_MS, getStore, newId } from "../src/store";
import worker from "../src/index";
import { issuePairingCode, claimPairingCode } from "../src/agent-pairing";

const entry = (expiresAt: string) => ({
  id: newId(), kind: "url", target: "https://example.com", score: 90,
  verdict: "Ready", report: { ok: true },
  createdAt: new Date().toISOString(), expiresAt,
});

describe("history store", () => {
  it("saves, lists without report, gets, deletes", async () => {
    const s = new MemoryStore();
    const e = entry(new Date(Date.now() + RETENTION_MS).toISOString());
    await s.saveHistory(e);
    const list = await s.listHistory(10);
    expect(list).toHaveLength(1);
    expect(list[0]).not.toHaveProperty("report");
    expect((await s.getHistory(e.id))?.score).toBe(90);
    expect(await s.deleteHistory(e.id)).toBe(true);
    expect(await s.getHistory(e.id)).toBeNull();
  });
  it("expired entries are purged (72h retention)", async () => {
    const s = new MemoryStore();
    const e = entry(new Date(Date.now() - 1000).toISOString());
    await s.saveHistory(e);
    expect(await s.getHistory(e.id)).toBeNull();
  });
});

describe("job queue + routes", () => {
  it("claim once, finish only from claimed", async () => {
    const s = new MemoryStore();
    const job = { id: newId(), kind: "repo", target: "a/b", status: "queued" as const,
      result: null, createdAt: new Date().toISOString(), claimedAt: null, finishedAt: null };
    await s.createJob(job);
    expect(await s.finishJob(job.id, true, {}, new Date().toISOString())).toBe(false);
    const claimed = await s.claimJob(new Date().toISOString());
    expect(claimed?.id).toBe(job.id);
    expect(await s.claimJob(new Date().toISOString())).toBeNull();
    expect(await s.finishJob(job.id, true, { score: 1 }, new Date().toISOString())).toBe(true);
    expect((await s.getJob(job.id))?.status).toBe("done");
  });

  it("HTTP: website job creation is 410; legacy claim/result need agent token", async () => {
    const env = {} as never;
    const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
      worker.fetch(new Request(`http://x${path}`, { method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify(body) }), env);
    // Pivot: the website no longer creates jobs.
    expect((await post("/api/jobs", { kind: "repo", target: "Adeen469/Vibe-Verdict" })).status)
      .toBe(410);
    // Legacy `vibe-agent start` jobs still flow through claim/result.
    const job = { id: newId(), kind: "repo", target: "Adeen469/Vibe-Verdict",
      status: "queued" as const, result: null, createdAt: new Date().toISOString(),
      claimedAt: null, finishedAt: null };
    await getStore(env).createJob(job);
    const { id } = job;
    expect((await post("/api/agent/jobs/claim", {})).status).toBe(401);
    const token = await claimPairingCode(issuePairingCode().code);
    const auth = { authorization: `Bearer ${token}` };
    const claim = await post("/api/agent/jobs/claim", {}, auth);
    const claimed = await claim.json() as { job: { id: string } };
    expect(claimed.job.id).toBe(id);
    const res = await post(`/api/agent/jobs/${id}/result`, { ok: true, result: { score: 88 } }, auth);
    expect(res.status).toBe(200);
    const got = await worker.fetch(new Request(`http://x/api/jobs/${id}`), env);
    expect(((await got.json()) as { status: string }).status).toBe("done");
    const hist = await worker.fetch(new Request("http://x/api/history"), env);
    expect(hist.status).toBe(200);
  });
});
