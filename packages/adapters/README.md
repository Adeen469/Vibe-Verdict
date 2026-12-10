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
