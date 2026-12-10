# Agent release — packaging done, publish is a manual step

The GitHub connector available to Muse can read releases but cannot create
one, so publishing is manual (one time per version). Until then the website
honestly says the release is not published and links the source repo — no
fake download.

## Build the archive (local)
```sh
cd apps/agent && npm run package          # -> dist/vibe-agent/ + SHA256SUMS
cd ../../dist && tar -czf vibe-agent.tar.gz vibe-agent
sha256sum vibe-agent.tar.gz               # note this checksum
```
Builds are unsigned (budget 0): Windows SmartScreen may warn; users verify
against `SHA256SUMS` inside the archive. Requires Node.js >= 18; Docker is
compulsory for complete sandbox testing (without it: partial audit only,
stated in the report). A real Docker run is still unverified — verify on a
machine with Docker before announcing the release as complete-audit-ready.

## Publish (GitHub UI, manual)
1. GitHub → Adeen469/Vibe-Verdict → Releases → Draft a new release.
2. Tag: `agent-v0.1.0`, title: `vibe-agent 0.1.0`.
3. Attach `vibe-agent.tar.gz`; put its SHA-256 in the release notes.
4. Publish. The archive URL becomes:
   `https://github.com/Adeen469/Vibe-Verdict/releases/download/agent-v0.1.0/vibe-agent.tar.gz`

## After publishing
- Set `VIBE_AGENT_URL` in `templates/github-actions/vibe-verdict-audit.yml`
  to that URL (the template currently fails loudly with a TODO until then).
- Flip `agent.releasePublished` in `apps/web/src/index.ts` (`/api/config`)
  and update the landing copy + CONTEXT.md.
