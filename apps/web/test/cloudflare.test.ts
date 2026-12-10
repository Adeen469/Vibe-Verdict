import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { allowRequestKv, checkRateLimit } from "../src/rate-limit";
import { enqueueAuditJob, handleQueueBatch, isAuditJobMessage } from "../src/audit-queue";
import { artifactKey, deleteArtifact, getArtifact, putArtifact } from "../src/artifacts";
import { MemoryStore, RETENTION_MS, newId, type D1Like } from "../src/store";
import type { AuditJobMessage, KvLike, R2Like } from "../src/bindings";

const fakeKv = (): KvLike & { map: Map<string, string> } => {
  const map = new Map<string, string>();
  return { map,
    get: async (k) => map.get(k) ?? null,
    put: async (k, v) => { map.set(k, v); } };
};
const fakeR2 = (): R2Like & { map: Map<string, ArrayBuffer> } => {
  const map = new Map<string, ArrayBuffer>();
  return { map,
    put: async (k, v) => { map.set(k, v as ArrayBuffer); },
    get: async (k) => map.has(k)
      ? { body: map.get(k)!, httpMetadata: { contentType: "image/png" } } : null,
    delete: async (k) => { map.delete(k); } };
};

describe("KV rate limit (RATE_LIMIT_KV)", () => {
  it("bound: allows 10/min then denies with retry-after", async () => {
    const kv = fakeKv(); const now = 1_700_000_040_000;
    for (let i = 0; i < 10; i++) expect((await allowRequestKv(kv, "1.2.3.4", now)).ok).toBe(true);
    const denied = await allowRequestKv(kv, "1.2.3.4", now);
    expect(denied.ok).toBe(false); expect(denied.retryAfterSec).toBeGreaterThan(0);
    expect((await checkRateLimit({ RATE_LIMIT_KV: kv }, "5.6.7.8", now)).via).toBe("kv");
  });
  it("fallback: no binding or KV error uses in-memory", async () => {
    expect((await checkRateLimit({}, "9.9.9.1")).via).toBe("memory");
    const broken: KvLike = { get: async () => { throw new Error("kv down"); },
      put: async () => { throw new Error("kv down"); } };
    const r = await checkRateLimit({ RATE_LIMIT_KV: broken }, "9.9.9.2");
    expect(r.via).toBe("memory"); expect(r.ok).toBe(true);
  });
});

describe("Queues dispatch (AUDIT_QUEUE)", () => {
  const job = { id: newId(), kind: "repo", target: "Adeen469/Vibe-Verdict" };
  it("bound: sends audit-job message", async () => {
    const sent: AuditJobMessage[] = [];
    const r = await enqueueAuditJob(
      { AUDIT_QUEUE: { send: async (m) => { sent.push(m); } } }, job);
    expect(r).toEqual({ queued: true, via: "queue" });
    expect(sent[0]).toMatchObject({ type: "audit-job", jobId: job.id, kind: "repo" });
  });
  it("fallback: no binding / send error -> direct with reason", async () => {
    const a = await enqueueAuditJob({}, job);
    expect(a.queued).toBe(false); if (!a.queued) expect(a.reason).toBe("Job waits for agent claim");
    const b = await enqueueAuditJob(
      { AUDIT_QUEUE: { send: async () => { throw new Error("down"); } } }, job);
    expect(b.queued).toBe(false);
  });
  it("consumer: creates missing job, acks; invalid dropped; duplicate skipped", async () => {
    const msg = (body: unknown) => ({ body, acked: false, retried: false,
      ack() { this.acked = true; }, retry() { this.retried = true; } });
    const good = msg({ type: "audit-job", jobId: newId(), kind: "url",
      target: "https://example.com", enqueuedAt: new Date().toISOString() });
    const bad = msg({ type: "nope" });
    const batch = { messages: [good, bad] } as never;
    const r1 = await handleQueueBatch(batch, {} as never);
    expect(r1).toEqual({ acked: 2, retried: 0, created: 1 });
    const r2 = await handleQueueBatch({ messages: [good] } as never, {} as never);
    expect(r2.created).toBe(0); // already in store
    expect(isAuditJobMessage(good.body)).toBe(true);
    expect(isAuditJobMessage({ type: "audit-job", jobId: "x" })).toBe(false);
  });
  it("HTTP: POST /api/jobs reports direct dispatch without binding", async () => {
    const res = await worker.fetch(new Request("http://x/api/jobs", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "repo", target: "Adeen469/Vibe-Verdict" }),
    }), {} as never);
    expect(res.status).toBe(202);
    const body = await res.json() as { dispatch: { via: string } };
    expect(body.dispatch.via).toBe("direct");
  });
});

describe("Cron cleanup (scheduled)", () => {
  it("memory: deletes expired reports + >72h jobs, keeps fresh", async () => {
    const s = new MemoryStore(); const now = Date.now();
    const old = new Date(now - RETENTION_MS - 1000).toISOString();
    const fresh = new Date(now).toISOString();
    await s.saveHistory({ id: newId(), kind: "url", target: "https://b.example",
      score: 1, verdict: "Needs Work", report: {}, createdAt: fresh,
      expiresAt: new Date(now + RETENTION_MS).toISOString() });
    // Direct insert: saveHistory() purges expired on write, cron is the sweeper.
    const oldEntry = { id: newId(), kind: "url", target: "https://a.example",
      score: 1, verdict: "Needs Work", report: {}, createdAt: old, expiresAt: old };
    s.history.set(oldEntry.id, oldEntry);
    await s.createJob({ id: newId(), kind: "url", target: "https://a.example",
      status: "done", result: null, createdAt: old, claimedAt: null, finishedAt: old });
    await s.createJob({ id: newId(), kind: "url", target: "https://b.example",
      status: "queued", result: null, createdAt: fresh, claimedAt: null, finishedAt: null });
    expect(await s.cleanupExpired(new Date(now).toISOString()))
      .toEqual({ history: 1, jobs: 1 });
    expect(await s.listHistory(10)).toHaveLength(1);
  });
  it("D1: issues both DELETEs with expiry/cutoff binds", async () => {
    const sql: string[] = []; const binds: unknown[][] = [];
    const db: D1Like = { prepare: (q) => ({ bind: (...v) => {
      sql.push(q); binds.push(v);
      return { run: async () => ({ meta: { changes: 3 } }),
        first: async () => null, all: async () => ({ results: [] }) };
    } }) };
    const { getStore } = await import("../src/store");
    const nowIso = new Date().toISOString();
    expect(await getStore({ DB: db }).cleanupExpired(nowIso))
      .toEqual({ history: 3, jobs: 3 });
    expect(sql[0]).toContain("DELETE FROM audits");
    expect(sql[1]).toContain("DELETE FROM agent_jobs");
    expect(binds[0]).toEqual([nowIso]);
  });
  it("worker.scheduled runs cleanup without bindings", async () => {
    const r = await worker.scheduled({ scheduledTime: Date.now() }, {} as never);
    expect(typeof r.history).toBe("number");
  });
});

describe("R2 artifacts (REPORTS_BUCKET)", () => {
  const id = newId(); const png = new Uint8Array([137, 80, 78, 71]).buffer;
  it("bound: put/get/delete roundtrip, whitelist enforced", async () => {
    const bucket = fakeR2();
    expect(artifactKey(id, "screenshot.png")).toBe(`artifacts/${id}/screenshot.png`);
    expect(artifactKey(id, "evil.exe")).toBeNull();
    expect((await putArtifact(bucket, id, "screenshot.png", png, "image/png")).ok).toBe(true);
    expect((await putArtifact(bucket, id, "screenshot.png", png, "text/html")).ok).toBe(false);
    const got = await getArtifact(bucket, id, "screenshot.png");
    expect(got.ok).toBe(true);
    expect((await deleteArtifact(bucket, id, "screenshot.png")).ok).toBe(true);
    expect((await getArtifact(bucket, id, "screenshot.png")).ok).toBe(false);
  });
  it("fallback: no binding -> 503 disabled with reason (API + unit)", async () => {
    const r = await putArtifact(undefined, id, "report.pdf", png, "application/pdf");
    expect(r.ok).toBe(false);
    if (!r.ok) { expect(r.status).toBe(503); expect(r.reason).toBe("Artifact storage is not available yet."); }
    const res = await worker.fetch(
      new Request(`http://x/api/artifacts/${id}/report.pdf`), {} as never);
    expect(res.status).toBe(503);
  });
  it("HTTP bound: PUT then GET screenshot", async () => {
    const bucket = fakeR2(); const env = { REPORTS_BUCKET: bucket } as never;
    const put = await worker.fetch(new Request(
      `http://x/api/artifacts/${id}/screenshot.png`,
      { method: "PUT", headers: { "content-type": "image/png" }, body: png }), env);
    expect(put.status).toBe(200);
    const get = await worker.fetch(
      new Request(`http://x/api/artifacts/${id}/screenshot.png`), env);
    expect(get.status).toBe(200);
    expect(get.headers.get("content-type")).toBe("image/png");
  });
});
