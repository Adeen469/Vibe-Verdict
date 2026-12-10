-- Vibe Verdict D1 schema (Phase 4/5 prep). Apply with:
--   wrangler d1 migrations apply vibe-verdict-db --env preview   (or production)
-- users table arrives in Phase 6 with auth; audits.user_id stays nullable.
CREATE TABLE IF NOT EXISTS audits (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  input_type TEXT NOT NULL CHECK (input_type IN ('url','repo')),
  input_ref TEXT NOT NULL,
  stack TEXT,
  status TEXT NOT NULL DEFAULT 'done',
  overall_score INTEGER,
  verdict TEXT,
  report_json TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audits_expires ON audits (expires_at);
CREATE INDEX IF NOT EXISTS idx_audits_created ON audits (created_at DESC);

CREATE TABLE IF NOT EXISTS agent_jobs (
  id TEXT PRIMARY KEY,
  audit_id TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('url','repo')),
  target TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','claimed','done','failed')),
  result_json TEXT,
  created_at TEXT NOT NULL,
  claimed_at TEXT,
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_status_created ON agent_jobs (status, created_at);

-- Pairing persistence (agent-pairing.ts is in-memory until wired to D1).
CREATE TABLE IF NOT EXISTS pairing_codes (
  code_hash TEXT PRIMARY KEY,
  expires_at TEXT NOT NULL,
  claimed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS agent_tokens (
  token_hash TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
