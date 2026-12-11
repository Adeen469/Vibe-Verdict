# Vibe Verdict

Free pre-launch checks for vibe-coders. Live:
https://vibe-verdict.qaengineer.workers.dev

- Website: the agent download + login place. Download needs no login.
  All testing runs in the CLI agent on your machine (`apps/agent`):
  `vibe-agent login`, then `vibe-agent audit owner/repo` — terminal report
  + PDF, private repos after connecting GitHub. No deployed URL needed.
- Website URL/repo audits and website-created sandbox jobs were removed
  in the 2026-12-12 pivot (`POST /api/audit` and `POST /api/jobs` now
  answer 410). The audit modules (`apps/web/src/url-audit.ts`,
  `src/repo-audit.ts`) stay as the reference implementation for the CLI.
- CLI login is a device flow (like `gh auth login`): the agent shows a
  code + link, you approve it in the browser, the agent gets its token.
  See `docs/SECRETS.md` for the `0005_device_auth.sql` migration.
- Legacy `vibe-agent start` polling mode (pair code + claim/progress/
  result) still works on the server; it is labelled legacy on the landing.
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
