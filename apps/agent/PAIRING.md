# Pairing flow — design (Phase 2)

How a local `vibe-agent` on the user's machine authenticates to the
Vibe Verdict server (Cloudflare Worker). No auth/credentials are added in
Phase 2; this is the contract the server side implements when pairing
endpoints land. User registration/auth itself stays Phase 6 per plan v1.1.

## Device login (pivot, 2026-12-12) — the current login path

`vibe-agent login` uses the RFC 8628-style device flow instead of a typed
pairing code:

1. CLI sends `POST /api/auth/device/code` (no body, no auth) and gets
   `{ device_code, user_code, verification_uri, verification_uri_complete,
   expires_in: 600, interval: 5 }`.
2. CLI prints the verification URL + user code; the user opens it in a
   browser, logs in (Google/GitHub/email), and enters the code
   (`POST /api/auth/device/authorize { user_code }` on the website).
3. CLI polls `POST /api/auth/device/token { device_code, grant_type:
   "device_code" }` every `interval` seconds: `{ error:
   "authorization_pending" }` (HTTP 400) while waiting, `{ error:
   "slow_down", interval }` if polling too fast (CLI then uses the
   returned interval), `{ error: "invalid_grant" }` for a wrong/expired/
   already-used code, `{ agent_token, token_type: "Bearer" }` once
   authorized. The device code is 256-bit, single-use, 10-minute expiry;
   the server stores only SHA-256 hashes of codes.
4. CLI stores `{ server, token, loggedInAt }` (merged with any existing
   config) in `~/.vibe-verdict/agent.json` (dir `0700`, file `0600`) and
   never prints the token or the device code. Ctrl-C cancels cleanly.
5. `vibe-agent whoami` calls `GET /api/agent/whoami` (Bearer agent token);
   the server answers `{ ok: true, agent: true }` (401 otherwise).
   `vibe-agent logout` deletes the local token file; there is no server
   logout endpoint for agent tokens, so the old token stays valid
   server-side until it expires or is revoked.
6. Private-repo clone: `GET /api/agent/github-token` (Bearer agent token)
   returns `{ token }` when GitHub is linked, 404 otherwise. The CLI
   retries the clone with that token in the URL in memory only — never
   logged, printed, or written to disk, cleared right after the clone.

## Pairing-code flow (legacy)

1. Signed-in user clicks "Pair local agent" on the website. Server generates
   a **6-digit numeric code**, stores only a hash of it bound to the user,
   with a **10-minute expiry**, and shows the code once.
2. User runs:
   `vibe-agent pair <6-digit-code> --server https://<vibe-verdict-host>`
3. Agent sends `POST /api/agent/pair/claim` with JSON `{ "code": "123456" }`
   over HTTPS (agent refuses plain HTTP except loopback for local dev).
4. Server verifies the code hash, checks expiry, and **consumes the code
   atomically (one-time claim)** — a second claim of the same code fails,
   even inside the 10-minute window. Failed claims are rate-limited per IP
   and per user (6 digits is only 10^6 possibilities; the short expiry,
   one-time use and rate limit are what make it safe).
5. On success the server creates an agent record and returns
   `{ "token": "<long-lived random token>", "agentId": "<id>" }` once.
   The server stores **only a hash of the token** (e.g. SHA-256 of a
   ≥256-bit random value), never the token itself.
6. Agent stores `{ server, token, agentId, pairedAt }` in
   `~/.vibe-verdict/agent.json` (directory mode `0700`, file mode `0600`)
   and never prints the token.

## Authenticated agent requests

Every later agent request (job claim, heartbeat, result upload) sends:

```
Authorization: Bearer <agent-token>
```

Server hashes the presented token and compares it (constant-time) with the
stored hash, resolves it to the agent + owning user, and only then serves
that user's jobs. Tokens are revocable server-side (delete/rotate the agent
record); revocation takes effect on the next request. Re-pairing issues a
new token and invalidates the old one for that agent slot.

## Rules

- Pairing code: 6 digits, 10-minute TTL, one-time claim, hashed at rest,
  rate-limited claim attempts, bound to the user who generated it.
- Agent token: long-lived, high-entropy, hashed server-side, shown once in
  the claim response, stored locally at `0600`, never logged or printed.
- Env vars / secrets from the user's machine are never sent to the server;
  the sandbox only receives dummy values for names in `.env.example`.
- Without Docker the agent reports a partial-audit limitation and exits
  nonzero rather than pretending complete testing ran.

After pairing, run `vibe-agent.cmd start` (Windows) / `./vibe-agent.sh start` (Linux) and leave the window open — it polls for sandbox jobs; pairing alone does not start anything. Ctrl-C stops.

## Legacy `start` after the pivot (2026-12-12)

`start` is legacy polling mode. The website no longer creates sandbox jobs
(`POST /api/jobs` returns 410 — "run the audit in the CLI agent"), so
`start` only runs jobs that already exist on the server; the claim /
progress / result endpoints stay for that mode. New audits run locally
with `vibe-agent audit` instead — no website job needed.
