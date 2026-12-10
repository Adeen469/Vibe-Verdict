// Templated AI fix-prompt generator (Phase 4). No LLM: a deterministic
// template turns each finding {category,severity,title,evidence,fix} into a
// copy-paste prompt the user can give their own AI coding tool.

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, untested: 4, pass: 5 };
export const ACTIONABLE = ["critical", "high", "medium", "low"];

function clean(text, max = 2000) {
  return String(text ?? "")
    // Strip control chars (keep \n\t) and defuse code fences so evidence
    // from an audited site cannot break out of the prompt's structure.
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "")
    .replace(/```/g, "`` `")
    .slice(0, max)
    .trim();
}

/**
 * One copy-paste prompt for a single finding.
 * Returns "" for pass findings (nothing to fix). Untested findings get a
 * "verify manually" prompt, since they were not proven either way.
 */
export function generateFixPrompt(finding, opts = {}) {
  if (!finding || finding.severity === "pass") return "";
  const target = clean(opts.target ?? "", 300);
  const stack = clean(opts.stack ?? "", 300);
  const title = clean(finding.title, 300);
  const evidence = clean(finding.evidence);
  const fix = clean(finding.fix, 1000);

  if (finding.severity === "untested") {
    return [
      `Help me manually verify an untested audit item${target ? ` in my app (${target})` : " in my app"}.`,
      ``,
      `## Untested item: ${title}`,
      `Category: ${clean(finding.category, 100)}`,
      `Why it was untested / evidence:`,
      "```",
      evidence || "(no evidence recorded)",
      "```",
      ``,
      `## What I need`,
      `1. Explain how to check this myself, step by step.`,
      `2. If the check reveals a real problem, fix it with the smallest safe change.`,
      `3. Do not claim it passes without actually verifying it.`,
    ].join("\n");
  }

  return [
    `Fix this issue in my app${target ? ` (${target})` : ""}${stack ? ` — stack: ${stack}` : ""}.`,
    ``,
    `## Issue: ${title}`,
    `Severity: ${finding.severity} | Category: ${clean(finding.category, 100)}`,
    ``,
    `## Evidence (from an automated audit — verify it in the code before changing anything)`,
    "```",
    evidence || "(no evidence recorded)",
    "```",
    ``,
    `## Required fix`,
    fix || "Fix the root cause of the issue above.",
    ``,
    `## Rules`,
    `- Make the smallest change that fully fixes the root cause; do not refactor unrelated code.`,
    `- Never weaken security to make the check pass (no disabling auth, CORS allow-all, or removing validation).`,
    `- Do not hardcode secrets or commit credentials.`,
    `- If the evidence turns out to be a false positive, explain why instead of changing code.`,
    ``,
    `## Done when`,
    `- The issue above no longer reproduces, and you show me how you verified that (test or manual check).`,
    `- Existing tests still pass; add a regression test for this issue if the project has tests.`,
  ].join("\n");
}

/**
 * Structured pack: one entry per actionable finding, worst first.
 * Pass findings are excluded; untested included only if opts.includeUntested.
 */
export function buildFixPromptPack(findings, opts = {}) {
  const wanted = new Set(opts.includeUntested ? [...ACTIONABLE, "untested"] : ACTIONABLE);
  return [...(findings ?? [])]
    .filter((f) => wanted.has(f.severity))
    .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9))
    .map((f) => ({
      title: f.title,
      category: f.category,
      severity: f.severity,
      evidence: f.evidence,
      fix: f.fix,
      prompt: generateFixPrompt(f, opts),
    }));
}

/** Single copy-paste text containing every prompt, worst first. */
export function generateFixPrompts(findings, opts = {}) {
  const pack = buildFixPromptPack(findings, opts);
  if (!pack.length) {
    return "No actionable findings — nothing to fix. 🎉";
  }
  const header =
    `Vibe Verdict fix prompts (${pack.length} issue${pack.length === 1 ? "" : "s"}, worst first). ` +
    `Paste one prompt at a time into your AI coding tool, fix, then re-run the audit.`;
  return [header, ...pack.map((p, i) => `\n---\n\n### ${i + 1}. [${p.severity}] ${clean(p.title, 300)}\n\n${p.prompt}`)].join("\n");
}
