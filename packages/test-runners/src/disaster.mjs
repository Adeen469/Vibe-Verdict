// Disaster checks (Phase 3) via injected hooks.
//
// The sandbox/agent owns the destructive operations (restart the container,
// start without env, kill the database); this module only orchestrates and
// judges. A hook is an async function returning:
//   true                      -> pass
//   false                     -> fail
//   { pass|ok: boolean, evidence?, reason? }
//   { status: "pass"|"fail"|"untested", evidence?, reason? }
// Throwing means fail (e.g. the app never came back), unless the error has
// code "HOOK_UNAVAILABLE", which means untested.
//
// A missing hook is ALWAYS "untested" with the reason — never a fake pass.

export const DISASTER_CHECKS = [
  {
    id: "restart",
    hookNames: ["restart", "onRestart"],
    title: "App recovers after restart",
    expectation:
      "Hook restarts the app/container and verifies it serves again and previously written data survives.",
    failFix:
      "Make startup idempotent and state persistent (DB/volume, not in-memory); add a healthcheck and restart policy.",
  },
  {
    id: "missing-env",
    hookNames: ["missingEnv", "missing-env", "onMissingEnv"],
    title: "App fails safely when required env is missing",
    expectation:
      "Hook starts the app without a required env var; the app must fail fast with a clear error, not run insecurely or with silent defaults.",
    failFix:
      "Validate required env vars at startup and exit with a clear message naming the missing variable (never its value).",
  },
  {
    id: "dependency-down",
    hookNames: ["dependencyDown", "dependency-down", "onDependencyDown"],
    title: "App degrades gracefully when a dependency is down",
    expectation:
      "Hook stops a dependency (e.g. database); the app must return clear errors/degraded responses without crashing, hanging, or losing data, and recover when it returns.",
    failFix:
      "Add timeouts, retries with backoff, and graceful error responses for dependency failures; never hang or crash the process.",
  },
];

const MAX_HOOK_TIMEOUT_MS = 5 * 60 * 1000;

function normalizeResult(check, raw) {
  if (raw === true) return { status: "pass", evidence: "Hook reported pass." };
  if (raw === false) return { status: "fail", evidence: "Hook reported fail." };
  if (raw && typeof raw === "object") {
    const status =
      raw.status === "pass" || raw.status === "fail" || raw.status === "untested"
        ? raw.status
        : raw.pass === true || raw.ok === true
          ? "pass"
          : raw.pass === false || raw.ok === false
            ? "fail"
            : null;
    if (status) {
      return {
        status,
        evidence: String(raw.evidence ?? raw.reason ?? `Hook reported ${status}.`).slice(0, 500),
        reason: raw.reason ? String(raw.reason).slice(0, 500) : undefined,
      };
    }
  }
  // An unrecognised return value proves nothing — untested, not pass.
  return {
    status: "untested",
    evidence: `Untested because the ${check.id} hook returned an unrecognised result; expected boolean or {pass, evidence}.`,
  };
}

async function runHook(check, hook, timeoutMs) {
  let timer;
  try {
    const raw = await Promise.race([
      Promise.resolve().then(() => hook()),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          const err = new Error(`hook timed out after ${timeoutMs}ms`);
          err.code = "HOOK_TIMEOUT";
          reject(err);
        }, timeoutMs);
      }),
    ]);
    return normalizeResult(check, raw);
  } catch (err) {
    if (err?.code === "HOOK_UNAVAILABLE") {
      return {
        status: "untested",
        evidence: `Untested because the ${check.id} hook is unavailable: ${err.message}`,
      };
    }
    // Timeout or throw during a disaster drill = the app did not recover.
    return {
      status: "fail",
      evidence: `${check.id} hook ${err?.code === "HOOK_TIMEOUT" ? "timed out" : "threw"}: ${String(err?.message ?? err).slice(0, 300)}`,
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * @param {object} opts
 * @param {object} [opts.hooks] { restart?, missingEnv?, dependencyDown? }
 * @param {number} [opts.timeoutMs] per-hook timeout (default 60s, cap 5min)
 * @returns {Promise<{findings:object[], results:Array<{id:string,
 *   status:"pass"|"fail"|"untested", evidence:string}>}>}
 */
export async function runDisasterChecks(opts = {}) {
  const hooks = opts.hooks ?? {};
  const timeoutMs = Math.min(Math.max(opts.timeoutMs ?? 60000, 10), MAX_HOOK_TIMEOUT_MS);
  const findings = [];
  const results = [];

  for (const check of DISASTER_CHECKS) {
    const hook = check.hookNames.map((n) => hooks[n]).find((h) => typeof h === "function");
    const result = hook
      ? await runHook(check, hook, timeoutMs)
      : {
          status: "untested",
          evidence:
            `Untested because no ${check.id} hook was provided by the sandbox/agent, ` +
            `so this could not be verified. ${check.expectation}`,
        };
    results.push({ id: check.id, status: result.status, evidence: result.evidence });
    findings.push({
      category: "Disaster Recovery",
      severity: result.status === "pass" ? "pass" : result.status === "fail" ? "high" : "untested",
      title:
        result.status === "pass"
          ? check.title
          : result.status === "fail"
            ? `Disaster check failed: ${check.title}`
            : `Disaster check untested: ${check.title}`,
      evidence: result.evidence,
      fix: result.status === "fail" ? check.failFix : "",
    });
  }
  return { findings, results };
}
