# Test runners — Phase 3

Sandbox test runners. Plain `.mjs`, no dependencies, Node ≥18 / browser-compatible
(fetch injectable for tests). Findings use the Phase 1 shape
`{category, severity, title, evidence, fix}` with severities
`critical|high|medium|low|pass|untested`; `untested` always carries the reason.

## Safety boundary

Every runner refuses non-sandbox targets (`src/target-guard.mjs`): only
`localhost`/`*.localhost`, `127.0.0.0/8`, `::1`, RFC1918 private IPs, IPv6 ULA,
and single-label/`*.local`/`*.internal`/`*.test` sandbox hostnames are allowed
by default. A caller that has itself verified an isolated sandbox with a
non-private hostname may pass `{ sandbox: true }`. Cloud metadata hosts are
refused even then. The guard is lexical (no DNS, browser-compatible) — real
isolation is the sandbox network around the runner.

## Modules

- `src/endpoint-security.mjs` — `runEndpointSecurity({baseUrl, endpoints?, sandbox?, fetchImpl?, timeoutMs?})`:
  security headers (HSTS untested+reason on http), CORS wildcard/reflection,
  unauthenticated-access probe, malformed-JSON invalid-input probe.
  Hard caps: 200 endpoints, 50 invalid-input probes; cross-origin endpoints skipped.
- `src/load-stress.mjs` — `runLoadTest({baseUrl, paths?, mode?, virtualUsers?, durationMs?, rampMs?, ...})`:
  fetch-based virtual users with ramp-up, latency percentiles (p50/p90/p95/p99),
  error rate (network/5xx; 4xx tracked separately), status counts.
  Hard caps (clamped + reported in `capsApplied`): load ≤100 VU, stress ≤200 VU,
  duration ≤5 min. Result always carries the same-2-cores caveat: generator and
  app share the sandbox CPU, so the slowdown point is approximate.
- `src/disaster.mjs` — `runDisasterChecks({hooks, timeoutMs?})`: restart /
  missing-env / dependency-down via injected hooks owned by the sandbox/agent.
  Hook returns boolean or `{pass, evidence}`; throwing = fail,
  `code:"HOOK_UNAVAILABLE"` or a missing hook = `untested` with reason — never
  a fake pass.

## Tests

```sh
npm test   # node --test
```

Browser/Lighthouse runner (`src/browser.mjs`): sandbox-only, injected Playwright/exec, Untested+reason when unavailable.
