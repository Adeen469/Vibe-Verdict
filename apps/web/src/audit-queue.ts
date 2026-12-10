// Optional Cloudflare Queues dispatch (AUDIT_QUEUE binding).
// POST /api/jobs always creates the job row first (D1 or memory), then
// tries to enqueue a dispatch message. Without the binding (or on queue
// error) it falls back to "direct": the job simply waits in the store for
// the local agent to claim it, exactly as before. The consumer handler
// materializes the job if the producing isolate's memory is not shared
// (no D1 yet), so a queued job is never lost.
import type { AuditJobMessage, QueueBatchLike, QueueLike } from "./bindings";
import { getStore, type Job } from "./store";
import type { Env } from "./types";

export type DispatchResult =
  | { queued: true; via: "queue" }
  | { queued: false; via: "direct"; reason: string };

export async function enqueueAuditJob(
  env: { AUDIT_QUEUE?: QueueLike<AuditJobMessage> },
  job: Pick<Job, "id" | "kind" | "target">,
): Promise<DispatchResult> {
  if (!env.AUDIT_QUEUE)
    return { queued: false, via: "direct",
      reason: "AUDIT_QUEUE binding not configured; job waits in store for agent claim" };
  try {
    await env.AUDIT_QUEUE.send({
      type: "audit-job", jobId: job.id,
      kind: job.kind === "repo" ? "repo" : "url", target: job.target,
      enqueuedAt: new Date().toISOString(),
    });
    return { queued: true, via: "queue" };
  } catch {
    return { queued: false, via: "direct",
      reason: "Queue send failed; job waits in store for agent claim" };
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export function isAuditJobMessage(v: unknown): v is AuditJobMessage {
  if (typeof v !== "object" || v === null) return false;
  const m = v as Record<string, unknown>;
  return m.type === "audit-job" && typeof m.jobId === "string" && UUID_RE.test(m.jobId)
    && (m.kind === "url" || m.kind === "repo")
    && typeof m.target === "string" && m.target.length > 0 && m.target.length <= 2048;
}

/** Queue consumer: ensure the job exists in the store, then ack.
 *  Invalid messages are acked (dropped) so they cannot poison the queue;
 *  store errors retry. */
export async function handleQueueBatch(
  batch: QueueBatchLike, env: Env,
): Promise<{ acked: number; retried: number; created: number }> {
  const store = getStore(env);
  let acked = 0, retried = 0, created = 0;
  for (const msg of batch.messages) {
    if (!isAuditJobMessage(msg.body)) { msg.ack(); acked++; continue; }
    try {
      const existing = await store.getJob(msg.body.jobId);
      if (!existing) {
        await store.createJob({
          id: msg.body.jobId, kind: msg.body.kind, target: msg.body.target,
          status: "queued", result: null,
          createdAt: msg.body.enqueuedAt || new Date().toISOString(),
          claimedAt: null, finishedAt: null,
        });
        created++;
      }
      msg.ack(); acked++;
    } catch {
      msg.retry(); retried++;
    }
  }
  return { acked, retried, created };
}
