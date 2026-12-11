# Phase 6 secrets — exact names, where each goes, activation order

Code for email-password + Google + GitHub login (one account), private repos, Turnstile, Gmail email reports
and Sentry is deployed but **disabled with a reason** until these secrets
exist. Public URL/public-repo audit keeps working meanwhile. Registration
becomes compulsory only when `AUTH_REQUIRED=true` (last step).

**Never paste secret values in chat or git.** Add each one in Cloudflare:
dashboard → Workers & Pages → `vibe-verdict` (production) → Settings →
Variables and Secrets → Add → type **Secret** (except where noted) → Deploy.
Repeat for `vibe-verdict-preview` if you want it there too. CLI alternative:
`cd apps/web && npx wrangler secret put NAME --env production` (it prompts
for the value; the value never touches chat/git).

## Step 0 — D1 migrations 0002 + 0003 + 0004 + 0005 (before login can work)
Cloudflare dashboard → Storage & Databases → D1 → `vibe-verdict-db` →
Console. Run statements ONE at a time (the console rejects multi-statement
paste). 0002 (`apps/web/migrations/0002_auth.sql`) was applied 2026-12-10.
Then run these 5 single queries from `0003_account_linking.sql`
(account linking: Google + GitHub on ONE account, no duplicates):

1. `CREATE TABLE IF NOT EXISTS user_identities (provider TEXT NOT NULL CHECK (provider IN ('google','github')), provider_id TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id), email TEXT, email_verified INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (provider, provider_id));`
2. `CREATE INDEX IF NOT EXISTS idx_user_identities_user ON user_identities (user_id);`
3. `CREATE INDEX IF NOT EXISTS idx_user_identities_email ON user_identities (email);`
4. `CREATE INDEX IF NOT EXISTS idx_users_email_lower ON users (lower(email));`
5. `INSERT OR IGNORE INTO user_identities (provider, provider_id, user_id, email, email_verified, created_at, updated_at) SELECT provider, provider_id, id, lower(email), 0, created_at, updated_at FROM users;`

Then run these 5 single queries from `0004_email_password.sql`
(email-password credentials, verification/reset tokens, job ownership):

1. `CREATE TABLE IF NOT EXISTS email_credentials (user_id TEXT PRIMARY KEY REFERENCES users(id), email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, email_verified INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);`
2. `CREATE INDEX IF NOT EXISTS idx_email_credentials_email ON email_credentials (email);`
3. `CREATE TABLE IF NOT EXISTS auth_tokens (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), email TEXT NOT NULL, purpose TEXT NOT NULL CHECK (purpose IN ('verify','reset')), expires_at TEXT NOT NULL, used_at TEXT, created_at TEXT NOT NULL);`
4. `CREATE INDEX IF NOT EXISTS idx_auth_tokens_user ON auth_tokens (user_id, purpose);`
5. `ALTER TABLE agent_jobs ADD COLUMN user_id TEXT;` (not idempotent — re-running errors "duplicate column name", harmless)

Until 0003 + 0004 are done, login returns the generic public reason
"Login coming soon." and nothing crashes; public audit keeps working.

Then run these 6 single queries from `0005_device_auth.sql`
(device authorization flow for CLI login — `vibe-agent login`):

1. `CREATE TABLE IF NOT EXISTS device_codes (device_code_hash TEXT PRIMARY KEY, user_code_hash TEXT NOT NULL UNIQUE, ip_hash TEXT NOT NULL, user_id TEXT, authorized INTEGER NOT NULL DEFAULT 0, expires_at TEXT NOT NULL, last_polled_at TEXT, polls INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);`
2. `CREATE INDEX IF NOT EXISTS idx_device_codes_user_code ON device_codes (user_code_hash);`
3. `CREATE INDEX IF NOT EXISTS idx_device_codes_ip_expires ON device_codes (ip_hash, expires_at);`
4. `CREATE INDEX IF NOT EXISTS idx_device_codes_expires ON device_codes (expires_at);`
5. `CREATE TABLE IF NOT EXISTS device_authorizations (device_code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), authorized_at TEXT NOT NULL, expires_at TEXT NOT NULL);`
6. `CREATE INDEX IF NOT EXISTS idx_device_auth_expires ON device_authorizations (expires_at);`

Until 0005 is done, the device flow still works via the in-memory fallback
in `src/device-auth.ts` (codes do not survive a Worker isolate restart) and
nothing crashes. Only SHA-256 hashes are stored — the device code, user
code and IP are never stored in plain text; codes expire after 10 minutes
and are single-use.

Account linking rules (all three: email-password + Google + GitHub, ONE
account, no duplication): a logged-in user gets **Connect GitHub** /
**Connect Google** and **Set / change password** to add the other login
methods to the SAME account (history, reports, agent pairing unchanged).
Logging in with a provider whose **verified** email matches an account
that verified the same email links to that account instead of creating a
duplicate; unverified/missing email never auto-merges, and an unverified
email signup can never capture a verified Google/GitHub account. An
identity already linked to a different account is refused — never
silently merged or stolen.

Email-password rules: passwords are PBKDF2-HMAC-SHA256 hashed (100k
iterations, unique salt). Email login is enabled only when `APP_SECRET`
plus the Gmail sender secrets exist, because verification/reset mail must
be sendable. **Unverified email accounts cannot log in.** Signup, resend
and forgot-password always answer generically (no account enumeration);
verification links last 24h, reset links 1h, both hashed + one-time;
reset logs out all sessions.

## Secrets (exact names)
| Name | What it is | Where you get it |
|---|---|---|
| `APP_SECRET` | Random 32+ char string you invent; signs OAuth state, encrypts stored GitHub tokens | Generate locally (password manager) |
| `GOOGLE_CLIENT_ID` | Google OAuth client id | Google Cloud Console → APIs & Services → Credentials → Create OAuth client ID (Web). Authorized redirect URI: `https://vibe-verdict.qaengineer.workers.dev/api/auth/callback/google` |
| `GOOGLE_CLIENT_SECRET` | Google OAuth client secret | Same screen |
| `GITHUB_CLIENT_ID` | GitHub **OAuth App** client id | GitHub → Settings → Developer settings → OAuth Apps → New. Homepage: `https://vibe-verdict.qaengineer.workers.dev`, callback: `https://vibe-verdict.qaengineer.workers.dev/api/auth/callback/github` |
| `GITHUB_CLIENT_SECRET` | GitHub OAuth App secret | Same screen (Generate a new client secret) |
| `GITHUB_PAT` | Optional fine-grained PAT, public-repo read (raises GitHub rate limit) | GitHub → Settings → Developer settings → Fine-grained tokens |
| `TURNSTILE_SITE_KEY` | Turnstile site key (public; shown in UI) | Cloudflare dashboard → Turnstile → Add widget (hostname `vibe-verdict.qaengineer.workers.dev`) |
| `TURNSTILE_SECRET` | Turnstile secret key | Same widget screen |
| `GMAIL_USER` | Dedicated Gmail address for report email (no paid domain; set its profile picture to the logo and display name to "Vibe Verdict") | Create the Gmail account |
| `GMAIL_APP_PASSWORD` | Gmail App Password (needs 2-Step Verification on that account) | Google Account → Security → App passwords |
| `SENTRY_DSN` | Optional Sentry DSN | sentry.io free project → Settings → Client Keys (DSN) |
| `AUTH_REQUIRED` | Plain variable (not secret): set to `true` **only after** login is verified working — this one switch makes registration compulsory | Cloudflare Worker Settings → Variables |

Why a GitHub **OAuth App** and not a GitHub App: one callback URL and a
client id/secret is the simplest setup, and the `repo` scope is what
private-repo read needs. Trade-off: the consent screen asks for broader
repo access than a GitHub App's per-repo installation. The token is stored
AES-GCM-encrypted with `APP_SECRET`, never logged, never sent to the browser.

## Activation order (one step at a time)
1. Apply migrations 0002 (done 2026-12-10) + 0003 + 0004 in the D1 console (Step 0).
2. Add `APP_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`,
   `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` → Deploy → test Google +
   GitHub logins (buttons enable automatically). Email-password also
   needs `GMAIL_USER` + `GMAIL_APP_PASSWORD` (step 3) before it enables.
3. Add `GITHUB_PAT` (optional), `TURNSTILE_SITE_KEY` + `TURNSTILE_SECRET`
   (widget appears on the login form), `GMAIL_USER` + `GMAIL_APP_PASSWORD`
   (Email-report button appears for logged-in users), `SENTRY_DSN` (optional).
4. Only after login works end-to-end: set `AUTH_REQUIRED=true` → Deploy.
   From then, audit/pairing/history require login. To roll back, set it to
   `false` (or delete it) and redeploy.

Check state any time: `GET /api/health` → `features` booleans,
`GET /api/config` → what is enabled + reason when not.
