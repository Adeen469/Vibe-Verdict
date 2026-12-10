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
  // Phase 6 secrets (names only here; values via Wrangler secrets /
  // dashboard — see docs/SECRETS.md). All optional: features stay
  // disabled with a reason until set.
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  APP_SECRET?: string;
  /** "true" makes registration compulsory (one switch, after secrets). */
  AUTH_REQUIRED?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET?: string;
  GMAIL_USER?: string;
  GMAIL_APP_PASSWORD?: string;
  SENTRY_DSN?: string;
  DB?: import("./store").D1Like;
  // Optional Cloudflare-max bindings — all have graceful fallbacks.
  RATE_LIMIT_KV?: import("./bindings").KvLike;
  AUDIT_QUEUE?: import("./bindings").QueueLike<import("./bindings").AuditJobMessage>;
  REPORTS_BUCKET?: import("./bindings").R2Like;
  ASSETS?: { fetch: (req: Request) => Promise<Response> };
}
