// History + agent job queue storage (Phase 4/5 prep).
// D1 when the DB binding exists, in-memory fallback otherwise (preview /
// local dev). Reports expire after 72h and are user-deletable. Pre-Phase-6
// there is no user account, so ids are unguessable UUIDs; ownership checks
// arrive with auth in Phase 6. Env values are never stored.
export interface D1Like {
  prepare(sql: string): {
    bind(...v: unknown[]): {
      run(): Promise<unknown>;
      first<T>(): Promise<T | null>;
      all<T>(): Promise<{ results: T[] }>;
    };
  };
}
export interface HistoryEntry {
  id: string; kind: string; target: string; score: number; verdict: string;
  userId?: string | null;
  report: unknown; createdAt: string; expiresAt: string;
}
export interface Job {
  id: string; kind: string; target: string; userId?: string | null;
  status: "queued" | "claimed" | "running" | "done" | "failed";
  stage?: string | null;
  result: unknown; createdAt: string; claimedAt: string | null; finishedAt: string | null;
}
export interface Store {
  saveHistory(e: HistoryEntry): Promise<void>;
  listHistory(limit: number, userId?: string | null): Promise<Omit<HistoryEntry, "report">[]>;
  getHistory(id: string): Promise<HistoryEntry | null>;
  deleteHistory(id: string): Promise<boolean>;
  createJob(j: Job): Promise<void>;
  claimJob(now: string, ownerUserId?: string | null): Promise<Job | null>;
  finishJob(id: string, ok: boolean, result: unknown, now: string, ownerUserId?: string | null): Promise<boolean>;
  progressJob(id: string, stage: string, ownerUserId?: string | null): Promise<boolean>;
  getJob(id: string): Promise<Job | null>;
  /** Cron cleanup: delete reports past expiry + jobs older than 72h. */
  cleanupExpired(nowIso: string): Promise<{ history: number; jobs: number }>;
}
export const RETENTION_MS = 72 * 3600_000;
export const newId = () => crypto.randomUUID();

class MemoryStore implements Store {
  history = new Map<string, HistoryEntry>();
  jobs = new Map<string, Job>();
  private purge(now = Date.now()) {
    for (const [k, v] of this.history) if (Date.parse(v.expiresAt) < now) this.history.delete(k);
  }
  async saveHistory(e: HistoryEntry) { this.purge(); this.history.set(e.id, e); }
  async listHistory(limit: number, userId?: string | null) {
    this.purge();
    return [...this.history.values()]
      .filter((e) => !userId || e.userId === userId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit).map(({ report: _r, ...rest }) => rest);
  }
  async getHistory(id: string) { this.purge(); return this.history.get(id) ?? null; }
  async deleteHistory(id: string) { return this.history.delete(id); }
  async createJob(j: Job) { this.jobs.set(j.id, j); }
  async claimJob(now: string, ownerUserId?: string | null) {
    const job = [...this.jobs.values()]
      .filter((j) => j.status === "queued" &&
        (!j.userId || j.userId === ownerUserId))
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt))[0];
    if (!job) return null;
    job.status = "claimed"; job.claimedAt = now;
    return job;
  }
  async finishJob(id: string, ok: boolean, result: unknown, now: string,
    ownerUserId?: string | null) {
    const job = this.jobs.get(id);
    if (!job || (job.status !== "claimed" && job.status !== "running")) return false;
    if (job.userId && job.userId !== ownerUserId) return false;
    job.status = ok ? "done" : "failed"; job.result = result; job.finishedAt = now;
    return true;
  }
  async progressJob(id: string, stage: string, ownerUserId?: string | null) {
    const job = this.jobs.get(id);
    if (!job || (job.status !== "claimed" && job.status !== "running")) return false;
    if (job.userId && job.userId !== ownerUserId) return false;
    job.status = "running"; job.stage = stage;
    return true;
  }
  async getJob(id: string) { return this.jobs.get(id) ?? null; }
  async cleanupExpired(nowIso: string) {
    const now = Date.parse(nowIso);
    const cutoff = now - RETENTION_MS;
    let history = 0, jobs = 0;
    for (const [k, v] of this.history)
      if (Date.parse(v.expiresAt) < now) { this.history.delete(k); history++; }
    for (const [k, v] of this.jobs)
      if (Date.parse(v.createdAt) < cutoff) { this.jobs.delete(k); jobs++; }
    return { history, jobs };
  }
}

type Row = Record<string, unknown>;
const histFromRow = (r: Row): HistoryEntry => ({
  id: String(r.id), kind: String(r.input_type), target: String(r.input_ref),
  score: Number(r.overall_score), verdict: String(r.verdict),
  userId: r.user_id ? String(r.user_id) : null,
  report: r.report_json ? JSON.parse(String(r.report_json)) : null,
  createdAt: String(r.created_at), expiresAt: String(r.expires_at),
});
const jobFromRow = (r: Row): Job => ({
  id: String(r.id), kind: String(r.kind), target: String(r.target),
  userId: r.user_id ? String(r.user_id) : null,
  status: String(r.status) as Job["status"],
  result: r.result_json ? JSON.parse(String(r.result_json)) : null,
  createdAt: String(r.created_at),
  claimedAt: r.claimed_at ? String(r.claimed_at) : null,
  finishedAt: r.finished_at ? String(r.finished_at) : null,
});

class D1Store implements Store {
  constructor(private db: D1Like) {}
  private purge() {
    return this.db.prepare("DELETE FROM audits WHERE expires_at < ?")
      .bind(new Date().toISOString()).run();
  }
  async saveHistory(e: HistoryEntry) {
    await this.purge();
    await this.db.prepare(
      "INSERT INTO audits (id,user_id,input_type,input_ref,status,overall_score,verdict,report_json,created_at,expires_at) VALUES (?,?,?,?,'done',?,?,?,?,?)",
    ).bind(e.id, e.userId ?? null, e.kind, e.target, e.score, e.verdict, JSON.stringify(e.report), e.createdAt, e.expiresAt).run();
  }
  async listHistory(limit: number, userId?: string | null) {
    await this.purge();
    const { results } = userId
      ? await this.db.prepare(
          "SELECT id,user_id,input_type,input_ref,overall_score,verdict,created_at,expires_at FROM audits WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
        ).bind(userId, limit).all<Row>()
      : await this.db.prepare(
          "SELECT id,user_id,input_type,input_ref,overall_score,verdict,created_at,expires_at FROM audits ORDER BY created_at DESC LIMIT ?",
        ).bind(limit).all<Row>();
    return results.map((r) => { const { report: _r, ...rest } = histFromRow(r); return rest; });
  }
  async getHistory(id: string) {
    await this.purge();
    const r = await this.db.prepare("SELECT * FROM audits WHERE id = ?").bind(id).first<Row>();
    return r ? histFromRow(r) : null;
  }
  async deleteHistory(id: string) {
    const before = await this.getHistory(id);
    if (!before) return false;
    await this.db.prepare("DELETE FROM audits WHERE id = ?").bind(id).run();
    return true;
  }
  async createJob(j: Job) {
    try {
      await this.db.prepare(
        "INSERT INTO agent_jobs (id,kind,target,status,created_at,user_id) VALUES (?,?,?,'queued',?,?)",
      ).bind(j.id, j.kind, j.target, j.createdAt, j.userId ?? null).run();
    } catch (e) {
      if (!/no column|has no column/i.test(e instanceof Error ? e.message : ""))
        throw e; // pre-0004 schema
      await this.db.prepare(
        "INSERT INTO agent_jobs (id,kind,target,status,created_at) VALUES (?,?,?,'queued',?)",
      ).bind(j.id, j.kind, j.target, j.createdAt).run();
    }
  }
  async claimJob(now: string, ownerUserId?: string | null) {
    let r: Row | null;
    try {
      r = await this.db.prepare(
        `SELECT * FROM agent_jobs WHERE status='queued'
           AND (user_id IS NULL OR user_id=?)
         ORDER BY created_at ASC LIMIT 1`,
      ).bind(ownerUserId ?? null).first<Row>();
    } catch (e) {
      if (!/no column|has no column/i.test(e instanceof Error ? e.message : ""))
        throw e;
      r = await this.db.prepare(
        "SELECT * FROM agent_jobs WHERE status='queued' ORDER BY created_at ASC LIMIT 1",
      ).bind().first<Row>();
    }
    if (!r) return null;
    // Conditional update: only one agent wins the claim.
    await this.db.prepare(
      "UPDATE agent_jobs SET status='claimed', claimed_at=? WHERE id=? AND status='queued'",
    ).bind(now, r.id).run();
    const after = await this.getJob(String(r.id));
    return after && after.status === "claimed" && after.claimedAt === now ? after : null;
  }
  async finishJob(id: string, ok: boolean, result: unknown, now: string,
    ownerUserId?: string | null) {
    const job = await this.getJob(id);
    if (!job || (job.status !== "claimed" && job.status !== "running")) return false;
    if (job.userId && job.userId !== ownerUserId) return false;
    await this.db.prepare(
      "UPDATE agent_jobs SET status=?, result_json=?, finished_at=? WHERE id=? AND status IN ('claimed','running')",
    ).bind(ok ? "done" : "failed", JSON.stringify(result ?? null), now, id).run();
    return true;
  }
  async progressJob(id: string, _stage: string, ownerUserId?: string | null) {
    const job = await this.getJob(id);
    if (!job || (job.status !== "claimed" && job.status !== "running")) return false;
    if (job.userId && job.userId !== ownerUserId) return false;
    await this.db.prepare(
      "UPDATE agent_jobs SET status='running' WHERE id=? AND status IN ('claimed','running')",
    ).bind(id).run();
    return true;
  }
  async getJob(id: string) {
    const r = await this.db.prepare("SELECT * FROM agent_jobs WHERE id = ?").bind(id).first<Row>();
    return r ? jobFromRow(r) : null;
  }
  async cleanupExpired(nowIso: string) {
    const cutoff = new Date(Date.parse(nowIso) - RETENTION_MS).toISOString();
    const changes = (r: unknown) =>
      Number((r as { meta?: { changes?: number } })?.meta?.changes ?? 0) || 0;
    const h = await this.db.prepare("DELETE FROM audits WHERE expires_at < ?")
      .bind(nowIso).run();
    const j = await this.db.prepare("DELETE FROM agent_jobs WHERE created_at < ?")
      .bind(cutoff).run();
    return { history: changes(h), jobs: changes(j) };
  }
}

const memory = new MemoryStore();
export function getStore(env: { DB?: D1Like }): Store {
  return env.DB ? new D1Store(env.DB) : memory;
}
export { MemoryStore };
