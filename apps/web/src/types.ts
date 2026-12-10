export type Severity = "critical" | "high" | "medium" | "low" | "pass" | "untested";
export interface Finding {
  category: string;
  severity: Severity;
  title: string;
  evidence: string;
  fix: string;
}
export interface AuditReport {
  kind: "url" | "repo";
  target: string;
  phase: 1;
  scopeNote: string;
  score: number;
  verdict: "Ready" | "Needs Work" | "Do Not Launch" | "Blocked";
  categories: { name: string; score: number; weight: number }[];
  findings: Finding[];
  limits: string[];
  generatedAt: string;
}
export interface Env {
  GITHUB_PAT?: string;
  DB?: import("./store").D1Like;
  // Optional Cloudflare-max bindings — all have graceful fallbacks.
  RATE_LIMIT_KV?: import("./bindings").KvLike;
  AUDIT_QUEUE?: import("./bindings").QueueLike<import("./bindings").AuditJobMessage>;
  REPORTS_BUCKET?: import("./bindings").R2Like;
  ASSETS?: { fetch: (req: Request) => Promise<Response> };
}
