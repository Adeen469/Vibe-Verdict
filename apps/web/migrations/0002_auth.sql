-- Vibe Verdict Phase 6 auth schema. Apply ONCE in the D1 dashboard Console
-- (Workers & Pages -> D1 -> vibe-verdict-db -> Console), or:
--   wrangler d1 migrations apply vibe-verdict-db --env production
-- Until this is applied, login endpoints report disabled + this reason and
-- the public audit keeps working. NOTE: the two ALTER TABLE statements are
-- not idempotent in SQLite — if you re-run the whole file they will error
-- with "duplicate column name"; that is harmless, the tables already exist.
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL CHECK (provider IN ('google','github')),
  provider_id TEXT NOT NULL,
  email TEXT,
  name TEXT,
  -- GitHub OAuth token, AES-GCM encrypted with APP_SECRET (never plaintext).
  github_token_enc TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (provider, provider_id)
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_audits_user ON audits (user_id, created_at DESC);

-- Bind pairing codes / agent tokens to the user who generated them.
ALTER TABLE pairing_codes ADD COLUMN user_id TEXT;
ALTER TABLE agent_tokens ADD COLUMN user_id TEXT;
