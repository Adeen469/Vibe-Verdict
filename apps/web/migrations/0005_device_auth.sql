-- Vibe Verdict device authorization flow (CLI login, RFC 8628-style).
-- Apply AFTER 0002 + 0003 + 0004, one statement at a time in the D1
-- dashboard Console (Workers & Pages -> D1 -> vibe-verdict-db -> Console), or:
--   wrangler d1 migrations apply vibe-verdict-db --env production
-- Until this is applied, the device flow still works via the in-memory
-- fallback in src/device-auth.ts (codes do not survive a Worker isolate
-- restart) and nothing crashes. All statements are safe to re-run
-- (IF NOT EXISTS). Only SHA-256 hashes are stored — the device code, user
-- code and IP are never stored in plain text; codes expire after 10
-- minutes and are single-use (authorizing consumes the pending code and
-- stores an authorization record; exchanging the token deletes it).
CREATE TABLE IF NOT EXISTS device_codes (
  device_code_hash TEXT PRIMARY KEY,
  user_code_hash TEXT NOT NULL UNIQUE,
  ip_hash TEXT NOT NULL,
  user_id TEXT,
  authorized INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT NOT NULL,
  last_polled_at TEXT,
  polls INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_device_codes_user_code ON device_codes (user_code_hash);
CREATE INDEX IF NOT EXISTS idx_device_codes_ip_expires ON device_codes (ip_hash, expires_at);
CREATE INDEX IF NOT EXISTS idx_device_codes_expires ON device_codes (expires_at);
CREATE TABLE IF NOT EXISTS device_authorizations (
  device_code_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  authorized_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_device_auth_expires ON device_authorizations (expires_at);
