# Vibe Verdict

Free pre-launch checks for vibe-coders. Live:
https://vibe-verdict.mr-adeen469.workers.dev

- Website: fetch-based URL checks + GitHub repo static checks (public repos
  without login; private repos after GitHub login once Phase 6 secrets are
  configured — see `docs/SECRETS.md`).
- Complete sandbox audit (browser/Lighthouse/load/stress/disaster) runs via
  the local agent + Docker on your machine (`apps/agent`); the release
  archive is not published yet (`docs/AGENT-RELEASE.md`).
- Anything not run is reported Untested with a reason. Reports are private
  and auto-delete after 72 hours.

## Layout
- `apps/web` — Cloudflare Worker (API) + static UI (light/dark)
- `apps/agent` — local agent CLI (pair/doctor/run, Docker sandbox)
- `packages/{adapters,test-runners,report}` — stack adapters, runners, report
- `templates/github-actions/` — Actions fallback (your free minutes)
- `docs/` — CLOUDFLARE.md, SECRETS.md, AGENT-RELEASE.md, PREVIEW.md
- `CONTEXT.md` — project state: done / remaining / blockers

## Run locally
```bash
npm install
npm run test:all
npm run typecheck
cd apps/web && npm run dev
```
