# Vibe Verdict

Free pre-launch checks for vibe-coders. **Phase 1 (preview):** fetch-based
URL checks + public GitHub repo static checks on Cloudflare Workers.
No Lighthouse/browser/load tests yet — those arrive with the local agent
(Phase 2–3). Full plan: `VIBE-VERDICT-FINAL-PLAN.md` v1.1 (goal files).

## Layout
- `apps/web` — Cloudflare Worker (API) + static UI (light/dark, approved palette/fonts)
- `apps/agent` — Phase 2 placeholder
- `packages/{adapters,test-runners,report}` — later-phase placeholders

## Run locally
```bash
npm install
npm test
npm run build          # typecheck + wrangler dry-run bundle
cd apps/web && npm run dev
```

## Preview deploy (needs Bilal's Cloudflare account)
See `docs/PREVIEW.md`. Preview must be gated with Cloudflare Access
(email one-time PIN) until Phase 6 auth exists.
