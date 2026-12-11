# Agent — local agent (CLI pivot, 2026-12-12)

Plain Node (>= 18) `.mjs`, no dependencies. Stack detection and Dockerfile
generation live in `packages/adapters`. All testing now happens in this CLI.

```sh
node src/cli.mjs login
node src/cli.mjs audit <owner/repo>
node src/cli.mjs doctor
node src/cli.mjs pair <6-digit-code> --server https://<host>
node src/cli.mjs run <repo-path> [--port N] [--timeout SECONDS] [--check]
```

- `login` — device flow (like `gh auth login`): `POST /api/auth/device/code`
  prints a URL + user code; you authorize on the website (Google/GitHub/
  email), the CLI polls `POST /api/auth/device/token` every 5s (respects
  `interval` + `slow_down`) until it gets an agent token, stored in
  `~/.vibe-verdict/agent.json` (dir `0700`, file `0600`) and never printed.
  Ctrl-C cancels cleanly. `logout` deletes the local token (no server
  logout endpoint exists — the old token stays valid server-side until it
  expires or is revoked). `whoami` calls `GET /api/agent/whoami` and prints
  logged-in / paired status without the token. Default server:
  `https://vibe-verdict.qaengineer.workers.dev` (`--server` overrides).
- `audit <owner/repo>` — clone depth-1, static audit (committed secrets,
  `.env`, `.gitignore` covers `.env`, CI, LICENSE, test script,
  `package.json`/lockfile — ported from `apps/web/src/repo-audit.ts`),
  then the Docker sandbox (monorepo + Cloudflare Worker supported) with
  endpoint security, browser/Lighthouse if available, load 10 VU +
  stress 50 VU sandbox-only, disaster + login Untested+reason. Prints the
  terminal report (category paragraphs + findings table + AI fix prompt)
  and saves `vibe-verdict-report-<owner>-<repo>-<YYYY-MM-DD>.pdf` +
  `.json` in the current directory (`--out-dir` overrides). Re-running
  prints a one-line re-test comparison (previous score -> now). Private
  repos: public clone fails, then the CLI fetches your linked GitHub token
  (`GET /api/agent/github-token`, Bearer agent token) and retries — the
  token lives only in memory, is never logged/printed/written, and is
  cleared after the clone. Without login + linked GitHub, private repos
  report Blocked + reason honestly.
- `pair` claims a one-time 6-digit code (`POST /api/agent/pair/claim`) and
  stores the returned token in `~/.vibe-verdict/agent.json` (dir `0700`,
  file `0600`); the token is never printed. See `PAIRING.md`.
- `doctor` reports node/Docker availability and pairing state.
- `run` detects the stack (Node / React+Vite / Next / Express), stages a
  copy of the repo excluding `.env*` (except `.env.example`), keys, `.git`,
  `node_modules` and symlinks, generates a Dockerfile, and runs it with
  caps: `--cpus=2 --memory=4g --memory-swap=4g --pids-limit=256
  --cap-drop=ALL --security-opt=no-new-privileges --read-only` + tmpfs
  `/tmp`, published on `127.0.0.1` only. Only env names from
  `.env.example` are passed, with dummy values — real local values are
  never read or uploaded. Container, image and staging dir are always
  removed. Without Docker it prints the partial-audit limitation and
  exits nonzero.

Scoring (`src/scoring.mjs`) is a plain-JS port of `apps/web/src/scoring.ts`:
same deductions (critical 60, high 25, medium 10, low 4) and verdicts
(85+ Ready, 60–84 Needs Work, <60 / any Critical = Do Not Launch). The web
weights (Security 25, Functional 20, Code quality 7, Legal 5) are kept
verbatim; the CLI adds the sandbox categories (Endpoint Security 10,
Performance 10, Accessibility 5, SEO 5, Disaster Recovery 5,
Best Practices 3) so runtime findings move the score too.

Tests: `npm test` (node:test, no Docker required).

Packaging: `npm run package` -> `dist/vibe-agent/` (Win/Linux launchers + SHA256SUMS, unsigned, Node>=18). `vibe-agent test <sandbox-url> [--lighthouse]` runs browser/Lighthouse checks.

`start` is legacy polling mode: it polls the paired server for sandbox jobs
(`vibe-agent.cmd start`, leave the window open, Ctrl-C stops). The website
no longer creates sandbox jobs (POST /api/jobs returns 410 since the pivot),
so `start` only runs jobs that already exist; new audits use
`vibe-agent audit` instead.

Monorepos work (2026-12-11): workspaces (npm/yarn/pnpm) and apps/* layouts
are detected, the main app is chosen with the choice + skipped candidates
printed in the job log and report, deps install at the workspace root, and
the app runs in its own directory under the same caps. Cloudflare Worker
apps run locally via `wrangler dev --local` (no login, no real bindings or
secrets). Build/start failures report the failing step and the real error
lines only — no buildkit prefixes or npm notices.
