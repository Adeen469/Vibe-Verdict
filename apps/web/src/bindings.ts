// Optional Cloudflare bindings (Cloudflare-max prep, Bilal approved
// 2026-12-10). Every binding is OPTIONAL: code must keep working with the
// in-memory/direct fallback until Bilal creates the resource in his
// Cloudflare dashboard and uncomments the block in wrangler.toml.
// Minimal structural types so tests can pass fakes.

export interface KvLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
}

export interface QueueLike<T = unknown> {
  send(message: T): Promise<void>;
}

export interface R2ObjectLike {
  body: ReadableStream | ArrayBuffer | null;
  httpMetadata?: { contentType?: string };
  size?: number;
}
export interface R2Like {
  put(key: string, value: ArrayBuffer | Uint8Array,
      opts?: { httpMetadata?: { contentType?: string } }): Promise<unknown>;
  get(key: string): Promise<R2ObjectLike | null>;
  delete(key: string): Promise<void>;
}

export interface AuditJobMessage {
  type: "audit-job";
  jobId: string;
  kind: "url" | "repo";
  target: string;
  enqueuedAt: string;
}

export interface QueueMessageLike<T = AuditJobMessage> {
  body: T;
  ack(): void;
  retry(): void;
}
export interface QueueBatchLike<T = AuditJobMessage> {
  messages: QueueMessageLike<T>[];
}
