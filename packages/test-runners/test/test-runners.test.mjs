import assert from "node:assert/strict";
import { test } from "node:test";
import {
  LOAD_MAX_VU,
  MAX_DURATION_MS,
  MAX_ENDPOINTS,
  STRESS_MAX_VU,
  assertSandboxTarget,
  isSandboxTarget,
  latencyStats,
  percentile,
  runDisasterChecks,
  runEndpointSecurity,
  runLoadTest,
} from "../src/index.mjs";

// ---------- target guard ----------

test("guard allows localhost / loopback / private / sandbox hosts", () => {
  for (const u of [
    "http://localhost:3000",
    "http://app.localhost:3000",
    "http://127.0.0.1:8080",
    "http://127.0.0.5:8080",
    "http://[::1]:3000",
    "http://192.168.1.20:3000",
    "http://10.0.0.4:3000",
    "http://172.16.0.9:3000",
    "http://app:3000", // docker-compose service name
    "http://sandbox-app.local:3000",
    "http://preview.internal:3000",
  ]) {
    assert.equal(isSandboxTarget(u), true, u);
  }
});

test("guard refuses public targets, metadata, credentials, bad protocols", () => {
  for (const u of [
    "https://example.com",
    "http://8.8.8.8",
    "http://172.32.0.1", // just outside RFC1918 172.16/12
    "http://169.254.169.254/latest/meta-data",
    "http://metadata.google.internal",
    "http://user:pass@localhost:3000",
    "ftp://localhost/files",
    "not a url",
  ]) {
    assert.equal(isSandboxTarget(u), false, u);
    assert.throws(() => assertSandboxTarget(u), /Refused|Not a valid/, u);
  }
  // Explicit sandbox flag never overrides the metadata hard refusal.
  assert.throws(
    () => assertSandboxTarget("http://169.254.169.254", { sandbox: true }),
    (e) => e.code === "TARGET_REFUSED",
  );
  // ...but does allow a caller-verified sandbox hostname.
  assert.equal(
    assertSandboxTarget("https://preview-123.example.dev", { sandbox: true }).hostname,
    "preview-123.example.dev",
  );
});

// ---------- endpoint security ----------

function mockResponse(status, body = "", headers = {}) {
  return { status, headers: new Headers(headers), text: async () => body };
}

const SECURE_HEADERS = {
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=()",
  "x-frame-options": "DENY",
};

test("endpoint security: secure app passes, no critical/high", async () => {
  const fetchImpl = async (url, init = {}) => {
    const { pathname } = new URL(url);
    if (init.method === "POST") return mockResponse(400, "bad json");
    if (pathname === "/") return mockResponse(200, "<html>ok</html>", SECURE_HEADERS);
    return mockResponse(401, "unauthorized");
  };
  const { findings } = await runEndpointSecurity({
    baseUrl: "http://127.0.0.1:3000",
    endpoints: ["/api/me", "/api/admin"],
    fetchImpl,
  });
  assert.equal(findings.filter((f) => ["critical", "high"].includes(f.severity)).length, 0);
  assert.ok(findings.some((f) => f.severity === "pass" && /reject unauthenticated/.test(f.title)));
  assert.ok(findings.some((f) => f.severity === "pass" && /malformed/i.test(f.title)));
  // HSTS over http sandbox is untested with a reason, not a pass.
  const hsts = findings.find((f) => /HSTS/.test(f.title));
  assert.equal(hsts.severity, "untested");
  assert.match(hsts.evidence, /Untested because/);
  for (const f of findings) {
    assert.deepEqual(Object.keys(f).sort(), ["category", "evidence", "fix", "severity", "title"]);
  }
});

test("endpoint security: wildcard CORS + open admin + crashing invalid input flagged", async () => {
  const fetchImpl = async (url, init = {}) => {
    const { pathname } = new URL(url);
    if (init.method === "POST") return mockResponse(500, "boom");
    if (pathname === "/") {
      return mockResponse(200, "<html></html>", {
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
      });
    }
    if (pathname === "/api/admin") {
      return mockResponse(200, JSON.stringify({ users: [{ id: 1 }] }), {
        "content-type": "application/json",
      });
    }
    return mockResponse(404, "nope");
  };
  const { findings } = await runEndpointSecurity({
    baseUrl: "http://localhost:3000",
    endpoints: ["/api/admin"],
    fetchImpl,
  });
  assert.ok(findings.some((f) => f.severity === "critical" && /CORS wildcard/.test(f.title)));
  assert.ok(findings.some((f) => f.severity === "critical" && /Unauthenticated access to \/api\/admin/.test(f.title)));
  assert.ok(findings.some((f) => f.severity === "high" && /Malformed input crashes/.test(f.title)));
  assert.ok(findings.some((f) => f.severity === "medium" && /Content-Security-Policy/.test(f.title)));
});

test("endpoint security: reflected CORS origin with credentials is critical", async () => {
  const fetchImpl = async (url, init = {}) => {
    if (init.method === "POST") return mockResponse(401);
    return mockResponse(200, "{}", {
      ...SECURE_HEADERS,
      "access-control-allow-origin": init.headers?.Origin ?? "",
      "access-control-allow-credentials": "true",
    });
  };
  const { findings } = await runEndpointSecurity({
    baseUrl: "http://localhost:3000",
    endpoints: ["/api/me"],
    fetchImpl,
  });
  assert.ok(findings.some((f) => f.severity === "critical" && /reflects arbitrary origins/.test(f.title)));
});

test("endpoint security: endpoint count hard-capped at 200, invalid-input probes capped", async () => {
  let posts = 0;
  const fetchImpl = async (url, init = {}) => {
    if (init.method === "POST") { posts++; return mockResponse(400); }
    return mockResponse(401, "", SECURE_HEADERS);
  };
  const endpoints = Array.from({ length: 250 }, (_, i) => `/api/item/${i}`);
  const result = await runEndpointSecurity({
    baseUrl: "http://127.0.0.1:3000",
    endpoints,
    fetchImpl,
  });
  assert.equal(result.endpointsRequested, 250);
  assert.equal(result.endpointsChecked, MAX_ENDPOINTS);
  assert.equal(result.capped, true);
  assert.ok(posts <= 50, `invalid-input probes capped, got ${posts}`);
  assert.ok(result.findings.some((f) => f.severity === "untested" && /capped/i.test(f.title)));
});

test("endpoint security: refuses public target before any fetch; skips cross-origin endpoints", async () => {
  let called = 0;
  const fetchImpl = async () => { called++; return mockResponse(401, "", SECURE_HEADERS); };
  await assert.rejects(
    runEndpointSecurity({ baseUrl: "https://example.com", fetchImpl }),
    (e) => e.code === "TARGET_REFUSED",
  );
  assert.equal(called, 0);

  const result = await runEndpointSecurity({
    baseUrl: "http://127.0.0.1:3000",
    endpoints: ["/api/me", "https://example.com/api/me"],
    fetchImpl,
  });
  assert.equal(result.crossOriginSkipped, 1);
  assert.equal(result.endpointsChecked, 1);
});

// ---------- load / stress ----------

test("load: VU and duration hard caps are clamped and reported", async () => {
  const fetchImpl = async () => mockResponse(200, "ok");
  const aborted = AbortSignal.abort(); // returns immediately; caps still applied
  const load = await runLoadTest({
    baseUrl: "http://127.0.0.1:3000",
    virtualUsers: 9999,
    durationMs: 60 * 60 * 1000,
    rampMs: 0,
    signal: aborted,
    fetchImpl,
  });
  assert.equal(load.virtualUsers, LOAD_MAX_VU);
  assert.equal(load.durationMs, MAX_DURATION_MS);
  assert.equal(load.capsApplied.length, 2);

  const stress = await runLoadTest({
    baseUrl: "http://127.0.0.1:3000",
    mode: "stress",
    virtualUsers: 9999,
    durationMs: 1000,
    rampMs: 0,
    signal: aborted,
    fetchImpl,
  });
  assert.equal(stress.virtualUsers, STRESS_MAX_VU);
});

test("load: refuses non-sandbox target before any fetch", async () => {
  let called = 0;
  const fetchImpl = async () => { called++; return mockResponse(200); };
  await assert.rejects(
    runLoadTest({ baseUrl: "https://example.com", fetchImpl }),
    (e) => e.code === "TARGET_REFUSED",
  );
  assert.equal(called, 0);
  await assert.rejects(
    runLoadTest({ baseUrl: "http://127.0.0.1:3000", paths: ["https://example.com/"], fetchImpl }),
    /cross-origin/,
  );
});

test("load: metrics, percentiles, error rate, same-cores caveat", async () => {
  let n = 0;
  const fetchImpl = async () => mockResponse(n++ % 2 === 0 ? 200 : 500, "x");
  const result = await runLoadTest({
    baseUrl: "http://localhost:3000",
    virtualUsers: 2,
    durationMs: 90,
    rampMs: 0,
    thinkTimeMs: 5,
    fetchImpl,
  });
  assert.ok(result.totalRequests > 0);
  assert.ok(result.errorRate > 0.3 && result.errorRate < 0.7, `errorRate ${result.errorRate}`);
  assert.ok(result.latency.p50Ms !== null && result.latency.p95Ms !== null);
  assert.match(result.caveat, /same 2 cores/);
  assert.match(result.caveat, /approximate/);
  assert.equal(result.findings[0].category, "Performance");
  assert.match(result.findings[0].evidence, /same 2 cores/);
});

test("percentile / latencyStats units", () => {
  const sorted = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
  assert.equal(percentile(sorted, 50), 50);
  assert.equal(percentile(sorted, 95), 100);
  assert.equal(percentile([], 50), null);
  const stats = latencyStats(sorted);
  assert.equal(stats.meanMs, 55);
  assert.equal(stats.maxMs, 100);
});

// ---------- disaster ----------

test("disaster: missing hooks are untested with reason, never pass", async () => {
  const { findings, results } = await runDisasterChecks({ hooks: {} });
  assert.equal(results.length, 3);
  assert.ok(results.every((r) => r.status === "untested"));
  assert.ok(findings.every((f) => f.severity === "untested"));
  assert.ok(findings.every((f) => /Untested because no .* hook/.test(f.evidence)));
});

test("disaster: pass / fail / throw / unavailable / timeout / garbage", async () => {
  const { findings, results } = await runDisasterChecks({
    hooks: {
      restart: async () => ({ pass: true, evidence: "back up in 2s, data intact" }),
      missingEnv: async () => false,
      dependencyDown: async () => { throw new Error("process crashed"); },
    },
  });
  assert.deepEqual(results.map((r) => r.status), ["pass", "fail", "fail"]);
  assert.equal(findings[0].severity, "pass");
  assert.equal(findings[1].severity, "high");
  assert.ok(findings[1].fix.length > 0);
  assert.match(findings[2].evidence, /process crashed/);

  const unavailable = await runDisasterChecks({
    hooks: {
      restart: async () => {
        const e = new Error("no docker");
        e.code = "HOOK_UNAVAILABLE";
        throw e;
      },
      missingEnv: async () => "yes", // unrecognised => untested, not pass
    },
    timeoutMs: 30,
  });
  assert.equal(unavailable.results[0].status, "untested");
  assert.equal(unavailable.results[1].status, "untested");
  assert.equal(unavailable.results[2].status, "untested"); // absent hook

  const timedOut = await runDisasterChecks({
    hooks: { restart: () => new Promise(() => {}) },
    timeoutMs: 30,
  });
  assert.equal(timedOut.results[0].status, "fail");
  assert.match(timedOut.results[0].evidence, /timed out/);
});
