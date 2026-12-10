# Agent download — served from the website

Direct download: https://vibe-verdict.mr-adeen469.workers.dev/downloads/vibe-agent.zip
(Windows/Linux, Node.js >= 18, Docker compulsory for complete sandbox
testing, unsigned build — Windows SmartScreen may warn. A real Docker run
is still unverified.)

Windows CMD:
```bat
curl -L -o vibe-agent.zip https://vibe-verdict.mr-adeen469.workers.dev/downloads/vibe-agent.zip
tar -xf vibe-agent.zip
cd vibe-agent
vibe-agent.cmd doctor
```

SHA-256 of the current zip is shown on the landing page, in `/api/config`
(`agent.sha256`), and at `/downloads/vibe-agent.zip.sha256`. The zip also
contains `SHA256SUMS` for its files.

## How it is served / regenerate after agent changes
The GitHub connector push is UTF-8-only (no binary), so the zip is embedded
base64 in `apps/web/src/agent-download.ts` and the Worker serves it at
`/downloads/vibe-agent.zip` (`run_worker_first` includes `/downloads/*`).
A local copy also lives at `apps/web/public/downloads/vibe-agent.zip`.
Regenerate: `cd apps/agent && npm run package`, zip `dist/vibe-agent/`
as `vibe-agent.zip` (top folder `vibe-agent/`), update
`apps/web/src/agent-download.ts` (base64 + SHA-256 + size) and
`apps/web/public/downloads/vibe-agent.zip.sha256`, update the landing
checksum, run tests, push.

GitHub Actions template `VIBE_AGENT_URL` points at the production download.

After pairing, run `vibe-agent.cmd start` (Windows) / `./vibe-agent.sh start` (Linux) and leave the window open — it polls for sandbox jobs; pairing alone does not start anything. Ctrl-C stops.
