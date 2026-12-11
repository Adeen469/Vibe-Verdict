# Agent — Phase 2 local agent MVP

Plain Node (>= 18) `.mjs`, no dependencies. Stack detection and Dockerfile
generation live in `packages/adapters`.

```sh
node src/cli.mjs doctor
node src/cli.mjs pair <6-digit-code> --server https://<host>
node src/cli.mjs run <repo-path> [--port N] [--timeout SECONDS] [--check]
```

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

Tests: `npm test` (node:test, no Docker required).

Packaging: `npm run package` -> `dist/vibe-agent/` (Win/Linux launchers + SHA256SUMS, unsigned, Node>=18). `vibe-agent test <sandbox-url> [--lighthouse]` runs browser/Lighthouse checks.

After pairing, run `vibe-agent.cmd start` (Windows) / `./vibe-agent.sh start` (Linux) and leave the window open — it polls for sandbox jobs; pairing alone does not start anything. Ctrl-C stops.

Monorepos work (2026-12-11): workspaces (npm/yarn/pnpm) and apps/* layouts
are detected, the main app is chosen with the choice + skipped candidates
printed in the job log and report, deps install at the workspace root, and
the app runs in its own directory under the same caps. Cloudflare Worker
apps run locally via `wrangler dev --local` (no login, no real bindings or
secrets). Build/start failures report the failing step and the real error
lines only — no buildkit prefixes or npm notices.
