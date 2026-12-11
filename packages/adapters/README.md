# Adapters — Phase 2

Stack detection + sandbox Dockerfile/start-command generation for `node`,
`react-vite`, `next` and `express` (plain Node `.mjs`, no dependencies).

- `detectFromPackageJson(pkg, fileList)` — pure detection
  (precedence: next > react-vite > express > node), also reports the
  package manager (npm/pnpm/yarn from lockfile) and lockfile presence.
- `detectStackInDir(dir)` — reads `package.json` + top-level files.
- `planFor(detection, pkg, fileList)` — `{ stack, internalPort: 3000,
  startCommand, buildCommand, dockerfile }`. The Dockerfile installs with
  `--ignore-scripts`, builds when needed, runs as the non-root `node`
  user, and binds `0.0.0.0:3000` inside the container (the agent publishes
  it on `127.0.0.1` only).
- `DOCKERIGNORE` — excludes `.env*` (except `.env.example`), keys,
  `.npmrc`, `.git`, `node_modules` from the image.

Tests: `npm test` (node:test).

Phase 4: Python Flask/Django/FastAPI detection+Dockerfile (`src/python.mjs`), Postgres/MySQL/Mongo/Redis sandbox services (`src/services.mjs`, internal network, dummy sandbox-only creds).

Monorepos (2026-12-11, `src/monorepo.mjs`): `detectRepo(dir)` recognises
npm/yarn workspaces, pnpm-workspace.yaml and conventional apps/* +
packages/* + services/* layouts, runs stack detection on every candidate,
skips pure libraries/CLIs with a stated reason, and picks the main app
deterministically (apps/ before packages/, then next > react-vite >
cloudflare-worker > express > Flask/Django/FastAPI > node-with-entry, then
web-like names). A workspace root with only orchestration scripts is never
treated as a Node app; a root framework app still wins. Workspace deps
install at the root (hoisted lockfile, `--ignore-scripts` always), the app
builds/runs in its own directory, and binaries resolve via PATH (app .bin,
then root .bin — no npx, nothing downloads at container start). Cloudflare
Worker apps (wrangler.toml/jsonc) run via `wrangler dev --local` on a glibc
slim image with a tmpfs `.wrangler`; without a wrangler dependency they are
Blocked with the reason, never a cryptic build failure.
