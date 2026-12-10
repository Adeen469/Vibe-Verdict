# Phase 6 secrets — exact names, where each goes, activation order

Code for Google/GitHub login, private repos, Turnstile, Gmail email reports
and Sentry is deployed but **disabled with a reason** until these secrets
exist. Public URL/public-repo audit keeps working meanwhile. Registration
becomes compulsory only when `AUTH_REQUIRED=true` (last step).

**Never paste secret values in chat or git.** Add each one in Cloudflare:
dashboard → Workers & Pages → `vibe-verdict` (production) → Settings →
Variables and Secrets → Add → type **Secret** (except where noted) → Deploy.
Repeat for `vibe-verdict-preview` if you want it there too. CLI alternative:
`cd apps/web && npx wrangler secret put NAME --env production` (it prompts
for the value; the value never touches chat/git).

## Step 0 — D1 migration 0002 (before login can work)
Cloudflare dashboard → Storage & Databases → D1 → `vibe-verdict-db` →
Console → paste the whole of `apps/web/migrations/0002_auth.sql` → Execute.
(The two `ALTER TABLE` lines error with "duplicate column name" if re-run —
harmless.) Until this is done, login returns
"disabled: Auth database tables are missing…" and nothing crashes.

## Secrets (exact names)
| Name | What it is | Where you get it |
|---|---|---|
| `APP_SECRET` | Random 32+ char string you invent; signs OAuth state, encrypts stored GitHub tokens | Generate locally (password manager) |
| `GOOGLE_CLIENT_ID` | Google OAuth client id | Google Cloud Console → APIs & Services → Credentials → Create OAuth client ID (Web). Authorized redirect URI: `https://vibe-verdict.mr-adeen469.workers.dev/api/auth/callback/google` |
| `GOOGLE_CLIENT_SECRET` | Google OAuth client secret | Same screen |
| `GITHUB_CLIENT_ID` | GitHub **OAuth App** client id | GitHub → Settings → Developer settings → OAuth Apps → New. Homepage: `https://vibe-verdict.mr-adeen469.workers.dev`, callback: `https://vibe-verdict.mr-adeen469.workers.dev/api/auth/callback/github` |
| `GITHUB_CLIENT_SECRET` | GitHub OAuth App secret | Same screen (Generate a new client secret) |
| `GITHUB_PAT` | Optional fine-grained PAT, public-repo read (raises GitHub rate limit) | GitHub → Settings → Developer settings → Fine-grained tokens |
| `TURNSTILE_SITE_KEY` | Turnstile site key (public; shown in UI) | Cloudflare dashboard → Turnstile → Add widget (hostname `vibe-verdict.mr-adeen469.workers.dev`) |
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
1. Apply migration 0002 in the D1 console (Step 0).
2. Add `APP_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`,
   `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` → Deploy → test both logins
   on the production site (login buttons enable automatically).
3. Add `GITHUB_PAT` (optional), `TURNSTILE_SITE_KEY` + `TURNSTILE_SECRET`
   (widget appears on the audit form), `GMAIL_USER` + `GMAIL_APP_PASSWORD`
   (Email-report button appears for logged-in users), `SENTRY_DSN` (optional).
4. Only after login works end-to-end: set `AUTH_REQUIRED=true` → Deploy.
   From then, audit/pairing/history require login. To roll back, set it to
   `false` (or delete it) and redeploy.

Check state any time: `GET /api/health` → `features` booleans,
`GET /api/config` → what is enabled + reason when not.
