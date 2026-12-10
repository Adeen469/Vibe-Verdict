# Cloudflare-max setup (optional bindings, graceful fallback)

Bilal approved 2026-12-10: use Cloudflare for everything it can do.
Heavy sandbox tests still run on the local agent (Workers free CPU limit).
Every binding below is OPTIONAL — the site deploys and works without any
of them; each one upgrades a fallback when created. Create resources in
the Cloudflare dashboard (or wrangler CLI), then uncomment the matching
block in `apps/web/wrangler.toml`, paste the real id, and redeploy.
Never put secret values in chat or git.

| Resource to create | Exact name | Binding | Fallback until created |
|---|---|---|---|
| D1 database | `vibe-verdict-db` | `DB` | history/jobs in-memory |
| KV namespace | `vibe-verdict-rate-limit` | `RATE_LIMIT_KV` | in-memory rate limiter |
| Queue | `vibe-verdict-audit-jobs` | `AUDIT_QUEUE` (producer+consumer) | direct dispatch, agent claims from store |
| R2 bucket | `vibe-verdict-reports` | `REPORTS_BUCKET` | artifact API 503 disabled + reason |
| Secret | — | `GITHUB_PAT` | unauthenticated GitHub rate limit |

## Dashboard steps
1. **D1** ✅ created by Bilal 2026-12-10 (`vibe-verdict-db`, binding `DB`
   enabled in wrangler.toml for preview+production). **Migration still
   needs applying**: paste the SQL from `apps/web/migrations/0001_init.sql`
   into the D1 dashboard Console (Storage & Databases → D1 →
   vibe-verdict-db → Console) and run it, OR from `apps/web`:
   `npx wrangler d1 migrations apply vibe-verdict-db --env preview`
   (remote). Then redeploy. Until migration is applied, tables don't
   exist and history/jobs won't persist.
2. **KV**: Storage & Databases → KV → Create namespace →
   `vibe-verdict-rate-limit`. Copy the namespace id into the commented
   `[[env.*.kv_namespaces]]` block (binding `RATE_LIMIT_KV`), uncomment,
   redeploy. Rate limits then apply across isolates (approx., KV is
   eventually consistent).
3. **Queues**: Compute → Queues → Create queue →
   `vibe-verdict-audit-jobs`. Uncomment both producer + consumer blocks
   (binding `AUDIT_QUEUE`), redeploy. Job creation then dispatches via
   the queue; the consumer makes sure the job exists for the agent.
4. **R2**: Storage & Databases → R2 → Create bucket →
   `vibe-verdict-reports` (activation may ask for a billing profile even
   on the free tier). Uncomment the `[[env.*.r2_buckets]]` block
   (binding `REPORTS_BUCKET`), redeploy. Enables
   `PUT/GET/DELETE /api/artifacts/<uuid>/{screenshot.png|screenshot.jpg|report.pdf}`
   (5 MB cap, type-whitelisted).
5. **Secret**: Worker → Settings → Variables and Secrets → add
   `GITHUB_PAT` (fine-grained, public-repo read-only) per environment.

## Already active, nothing to create
- **Cron trigger** (hourly, minute 17): deletes reports past their 72h
  expiry and jobs older than 72h. Works with D1 or in-memory.
- **Access gate** on preview; **Workers** website/API.

Check what is bound at any time: `GET /api/health` →
`bindings: {db, kv, queue, r2}` booleans.
