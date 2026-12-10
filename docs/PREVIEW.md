# Phase 1 preview — Cloudflare + Access gate

Nothing here is deployed yet. These steps need Bilal's Cloudflare account;
no secrets are shared in chat.

1. Bilal creates/logs into a free Cloudflare account and runs, in `apps/web`:
   `npx wrangler login` (browser OAuth on his machine).
2. Optional: `npx wrangler secret put GITHUB_PAT --env preview`
   (fine-grained PAT, public repositories read-only; raises GitHub REST
   limit to 5000 req/hr). Paste the token only into the Wrangler prompt.
3. Deploy preview: `npm run deploy:preview`
   → `https://vibe-verdict-preview.<account>.workers.dev`
4. Gate it BEFORE sharing the URL (Cloudflare dashboard):
   Zero Trust → Access → Applications → Add application → Self-hosted →
   domain = the preview workers.dev host → policy: Allow → Include →
   Emails → Bilal's email. Login method: One-time PIN (free tier).
5. Verify: open the preview URL in a private window — Access PIN screen
   must appear; after PIN entry the Phase 1 UI loads.

Production deployment is Phase 5; auth/registration is Phase 6.
Until then the Access gate stays on.

## Secrets / bindings Bilal adds in Cloudflare (names only, never in chat/git)
- Secret `GITHUB_PAT` (preview env): fine-grained PAT, public-repo read only.
- D1 binding `DB` (database `vibe-verdict-db`): create + paste database_id
  in wrangler.toml, apply `apps/web/migrations/0001_init.sql`.
  Without it, history/jobs use the in-memory fallback.
