// Load / stress runner (Phase 3): fetch-based virtual users against a
// sandbox target only.
//
// Hard caps (never exceeded; over-cap requests are clamped and reported in
// `capsApplied`): load <= 100 VU, stress <= 200 VU, duration <= 5 minutes.
// Targets are refused by target-guard unless localhost/private-sandbox or
// explicitly flagged { sandbox: true } by a caller that verified isolation.

import { assertSandboxTarget } from "./target-guard.mjs";

export const LOAD_MAX_VU = 100;
export const STRESS_MAX_VU = 200;
export const MAX_DURATION_MS = 5 * 60 * 1000;
const MAX_SAMPLES = 50000; // reservoir cap so a fast local app cannot OOM us

export const SAME_CORES_CAVEAT =
  "Caveat: the load generator and the app share the same 2 cores in the " +
  "sandbox, so the measured slowdown/breaking point is approximate — the " +
  "generator itself competes for CPU. Treat the numbers as a relative " +
  "signal, not production capacity.";

export function percentile(sortedAsc, p) {
  if (!sortedAsc.length) return null;
  const idx = Math.min(sortedAsc.length - 1, Math.ceil((p / 100) * sortedAsc.length) - 1);
  return sortedAsc[Math.max(0, idx)];
}

export function latencyStats(samples) {
  if (!samples.length) {
    return { count: 0, minMs: null, meanMs: null, p50Ms: null, p90Ms: null, p95Ms: null, p99Ms: null, maxMs: null };
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const round = (n) => (n === null ? null : Math.round(n * 10) / 10);
  return {
    count: samples.length,
    minMs: round(sorted[0]),
    meanMs: round(sorted.reduce((a, b) => a + b, 0) / sorted.length),
    p50Ms: round(percentile(sorted, 50)),
    p90Ms: round(percentile(sorted, 90)),
    p95Ms: round(percentile(sorted, 95)),
    p99Ms: round(percentile(sorted, 99)),
    maxMs: round(sorted[sorted.length - 1]),
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * @param {object} opts
 * @param {string} opts.baseUrl sandbox base URL (guarded)
 * @param {string[]} [opts.paths] same-origin paths, round-robin (default ["/"])
 * @param {"load"|"stress"} [opts.mode] stress raises the VU cap to 200
 * @param {number} [opts.virtualUsers] clamped to the mode cap
 * @param {number} [opts.durationMs] clamped to 5 minutes
 * @param {number} [opts.rampMs] stagger VU starts over this window
 * @param {number} [opts.thinkTimeMs] pause between a VU's requests
 * @param {number} [opts.timeoutMs] per-request timeout
 * @param {boolean} [opts.sandbox] explicit verified-sandbox flag
 * @param {Function} [opts.fetchImpl] injectable fetch (tests)
 * @param {AbortSignal} [opts.signal] external stop
 */
export async function runLoadTest(opts = {}) {
  const base = assertSandboxTarget(opts.baseUrl, { sandbox: opts.sandbox === true });
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") throw new TypeError("fetch is not available; pass fetchImpl");

  const mode = opts.mode === "stress" ? "stress" : "load";
  const vuCap = mode === "stress" ? STRESS_MAX_VU : LOAD_MAX_VU;
  const capsApplied = [];

  let virtualUsers = opts.virtualUsers ?? (mode === "stress" ? 100 : 10);
  if (!Number.isFinite(virtualUsers) || virtualUsers < 1) {
    throw new RangeError(`virtualUsers must be >= 1, got ${opts.virtualUsers}`);
  }
  virtualUsers = Math.floor(virtualUsers);
  if (virtualUsers > vuCap) {
    capsApplied.push(`virtualUsers clamped ${virtualUsers} -> ${vuCap} (${mode} cap)`);
    virtualUsers = vuCap;
  }

  let durationMs = opts.durationMs ?? 10000;
  if (!Number.isFinite(durationMs) || durationMs <= 0) {
    throw new RangeError(`durationMs must be > 0, got ${opts.durationMs}`);
  }
  if (durationMs > MAX_DURATION_MS) {
    capsApplied.push(`durationMs clamped ${durationMs} -> ${MAX_DURATION_MS} (5min cap)`);
    durationMs = MAX_DURATION_MS;
  }

  const rampMs = Math.min(Math.max(opts.rampMs ?? Math.min(10000, durationMs / 4), 0), durationMs);
  const thinkTimeMs = Math.max(opts.thinkTimeMs ?? 0, 0);
  const timeoutMs = Math.min(Math.max(opts.timeoutMs ?? 10000, 100), 60000);

  const rawPaths = opts.paths?.length ? opts.paths : [opts.path ?? "/"];
  const urls = rawPaths.map((p) => {
    const u = new URL(p, base);
    if (u.origin !== base.origin) {
      throw new RangeError(`Refused cross-origin load path: ${p}`);
    }
    return u;
  });

  const samples = [];
  let total = 0;
  let errors = 0; // network/timeout or HTTP >= 500
  let clientErrors = 0; // HTTP 4xx, tracked separately
  const statusCounts = {};
  let pathIdx = 0;

  const record = (ms) => {
    total++;
    if (samples.length < MAX_SAMPLES) samples.push(ms);
    else {
      // Reservoir sampling keeps percentiles representative past the cap.
      const j = Math.floor(Math.random() * total);
      if (j < MAX_SAMPLES) samples[j] = ms;
    }
  };

  const startedAt = Date.now();
  const deadline = startedAt + durationMs;
  const stopped = () => Date.now() >= deadline || opts.signal?.aborted;

  async function virtualUser(index) {
    if (rampMs > 0 && virtualUsers > 1) {
      await sleep((rampMs * index) / virtualUsers);
    }
    while (!stopped()) {
      const url = urls[pathIdx++ % urls.length];
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs);
      const t0 = performance.now();
      try {
        const res = await fetchImpl(url, { method: "GET", redirect: "manual", signal: ctrl.signal });
        // Drain the body so sockets are released; mocks may omit text().
        try { await res.text?.(); } catch { /* body drain is best-effort */ }
        record(performance.now() - t0);
        statusCounts[res.status] = (statusCounts[res.status] ?? 0) + 1;
        if (res.status >= 500) errors++;
        else if (res.status >= 400) clientErrors++;
      } catch {
        record(performance.now() - t0);
        statusCounts.network_error = (statusCounts.network_error ?? 0) + 1;
        errors++;
      } finally {
        clearTimeout(timer);
      }
      if (thinkTimeMs > 0 && !stopped()) await sleep(thinkTimeMs);
    }
  }

  await Promise.all(Array.from({ length: virtualUsers }, (_, i) => virtualUser(i)));
  const elapsedMs = Date.now() - startedAt;
  const stats = latencyStats(samples);
  const errorRate = total ? errors / total : 0;

  const findings = [];
  const label = mode === "stress" ? "Stress" : "Load";
  if (total === 0) {
    findings.push({
      category: "Performance", severity: "untested",
      title: `${label} test produced no requests`,
      evidence: `Untested because no request completed in ${durationMs}ms. ${SAME_CORES_CAVEAT}`,
      fix: "",
    });
  } else if (errorRate > 0.05 || (stats.p95Ms ?? 0) > 5000) {
    findings.push({
      category: "Performance", severity: "high",
      title: `${label} test: app struggles at ${virtualUsers} VU`,
      evidence: `${total} requests, error rate ${(errorRate * 100).toFixed(1)}%, p95 ${stats.p95Ms}ms. ${SAME_CORES_CAVEAT}`,
      fix: "Profile the slow/erroring endpoints, add caching/indexes, and re-test.",
    });
  } else if (errorRate > 0.01 || (stats.p95Ms ?? 0) > 2000) {
    findings.push({
      category: "Performance", severity: "medium",
      title: `${label} test: degradation at ${virtualUsers} VU`,
      evidence: `${total} requests, error rate ${(errorRate * 100).toFixed(1)}%, p95 ${stats.p95Ms}ms. ${SAME_CORES_CAVEAT}`,
      fix: "Investigate p95 latency and errors before launch; re-test after fixes.",
    });
  } else {
    findings.push({
      category: "Performance", severity: "pass",
      title: `${label} test held at ${virtualUsers} VU`,
      evidence: `${total} requests, error rate ${(errorRate * 100).toFixed(1)}%, p95 ${stats.p95Ms}ms. ${SAME_CORES_CAVEAT}`,
      fix: "",
    });
  }

  return {
    mode,
    virtualUsers,
    durationMs,
    rampMs,
    elapsedMs,
    totalRequests: total,
    requestsPerSecond: elapsedMs ? Math.round((total / (elapsedMs / 1000)) * 10) / 10 : 0,
    errors,
    clientErrors,
    errorRate: Math.round(errorRate * 10000) / 10000,
    statusCounts,
    latency: stats,
    capsApplied,
    caveat: SAME_CORES_CAVEAT,
    findings,
  };
}
