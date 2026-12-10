-- Vibe Verdict account linking (Google + GitHub on ONE account, no duplicates).
-- Apply AFTER 0002, one statement at a time in the D1 dashboard Console
-- (Workers & Pages -> D1 -> vibe-verdict-db -> Console), or:
--   wrangler d1 migrations apply vibe-verdict-db --env production
-- Until this is applied, login reports disabled + this reason and the
-- public audit keeps working. Safe to re-run (IF NOT EXISTS / OR IGNORE).
CREATE TABLE IF NOT EXISTS user_identities (
  provider TEXT NOT NULL CHECK (provider IN ('google','github')),
  provider_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id),
  email TEXT,
  email_verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (provider, provider_id)
);
CREATE INDEX IF NOT EXISTS idx_user_identities_user ON user_identities (user_id);
CREATE INDEX IF NOT EXISTS idx_user_identities_email ON user_identities (email);
CREATE INDEX IF NOT EXISTS idx_users_email_lower ON users (lower(email));
INSERT OR IGNORE INTO user_identities (provider, provider_id, user_id, email, email_verified, created_at, updated_at) SELECT provider, provider_id, id, lower(email), 0, created_at, updated_at FROM users;
