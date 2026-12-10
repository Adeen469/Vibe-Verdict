-- Vibe Verdict email + password auth (all-three login: email-password,
-- Google, GitHub on ONE account, no duplication).
-- Apply AFTER 0002 + 0003, one statement at a time in the D1 dashboard
-- Console (Workers & Pages -> D1 -> vibe-verdict-db -> Console), or:
--   wrangler d1 migrations apply vibe-verdict-db --env production
-- Until this is applied, email login reports "Login coming soon." and the
-- public audit keeps working. Statements 1-4 are safe to re-run
-- (IF NOT EXISTS). Statement 5 (ALTER TABLE) is NOT idempotent: re-running
-- it errors with "duplicate column name", which is harmless.
--
-- Note: users.provider has a legacy CHECK (google/github only), so email
-- accounts store a sentinel provider_id 'email:<user-id>'; the real
-- credential anchor is email_credentials below. Passwords are stored only
-- as PBKDF2-HMAC-SHA256 hashes; verification/reset tokens only as hashes.
CREATE TABLE IF NOT EXISTS email_credentials (
  user_id TEXT PRIMARY KEY REFERENCES users(id),
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  email_verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_email_credentials_email ON email_credentials (email);
CREATE TABLE IF NOT EXISTS auth_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  email TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('verify','reset')),
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_tokens_user ON auth_tokens (user_id, purpose);
ALTER TABLE agent_jobs ADD COLUMN user_id TEXT;
