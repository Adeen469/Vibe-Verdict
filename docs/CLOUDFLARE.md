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
| Queue | `vibe-verdict-audit-jobs` | `AUDIT_QUEUE` (producer both envs, consumer production only) | direct dispatch, agent claims from store |
| R2 bucket | `vibe-verdict-reports` | `REPORTS_BUCKET` | artifact API 503 disabled + reason |
| Secret | — | `GITHUB_PAT` | unauthenticated GitHub rate limit |

## Dashboard steps
1. **D1** ✅ created by Bilal 2026-12-10 (`vibe-verdict-db`, binding `DB`
   enabled in wrangler.toml for preview+production). **Migration applied
   successfully by Bilal in the D1 dashboard Console 2026-12-10** — all
   statements from `apps/web/migrations/0001_init.sql` executed, tables
   created. Redeploy for the binding to take effect.
2. **KV** ✅ created by Bilal 2026-12-10 (`vibe-verdict-rate-limit`,
   binding `RATE_LIMIT_KV` enabled in wrangler.toml for
   preview+production). Rate limits apply across isolates after redeploy
   (approx., KV is eventually consistent).
3. **Queues** ✅ created by Bilal 2026-12-10 (`vibe-verdict-audit-jobs`;
   producer binding `AUDIT_QUEUE` enabled in wrangler.toml for
   preview+production, consumer **production only** — a queue allows
   just one consumer). After redeploy, job creation dispatches via the
   queue; the consumer makes sure the job exists for the agent.
   ⚠️ The 2026-12-10 production deploy went live but failed at the
   trigger step ("already has a consumer", code 11004) because the
   preview worker had registered as consumer first. The preview
   consumer is now removed from wrangler.toml; if the production
   redeploy still fails the same way, delete the existing
   `vibe-verdict-preview` consumer in the dashboard (Compute → Queues →
   `vibe-verdict-audit-jobs` → Bindings), then redeploy production.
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

## Self-audit note (2026-12-10)
Auditing our own workers.dev URL from the Worker itself needs
`compatibility_flags = ["global_fetch_strictly_public"]` in
`apps/web/wrangler.toml` (top level + preview + production);
without it Cloudflare short-circuits same-account workers.dev
fetches (error 1042 / cached 404) and the audit reports false
404/missing-meta findings. Static assets bypass the Worker
(`run_worker_first` only `/api/*`), so security headers for static
HTML live in `apps/web/public/_headers` (mirrors `SECURITY_HEADERS`
in `src/index.ts`).
