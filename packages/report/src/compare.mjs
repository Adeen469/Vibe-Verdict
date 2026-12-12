// Re-test comparison (Phase 4): what got fixed, what's new, score delta.
//
// Accepts full report objects ({score, verdict, categories, findings}) or
// bare findings arrays. A finding's identity is category + normalised title
// (evidence text may legitimately change between runs). Only actionable
// severities (critical/high/medium/low) count as fixed/new/persisting;
// pass/untested are not issues.

const ACTIONABLE = new Set(["critical", "high", "medium", "low"]);

export function findingKey(f) {
  return `${String(f?.category ?? "").trim().toLowerCase()}::${String(f?.title ?? "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ")}`;
}

function actionableMap(reportOrFindings) {
  const findings = Array.isArray(reportOrFindings)
    ? reportOrFindings
    : reportOrFindings?.findings ?? [];
  const map = new Map();
  for (const f of findings) {
    if (ACTIONABLE.has(f.severity)) map.set(findingKey(f), f);
  }
  return map;
}

const scoreOf = (r) => (typeof r?.score === "number" && Number.isFinite(r.score) ? r.score : null);

/**
 * @returns {{previousScore:number|null, currentScore:number|null,
 *   scoreDelta:number|null, previousVerdict:string|null,
 *   currentVerdict:string|null, verdictChanged:boolean,
 *   fixed:object[], newFindings:object[], persisting:object[],
 *   severityChanges:Array<{title:string,category:string,from:string,to:string}>,
 *   categoryDeltas:Array<{name:string,previous:number,current:number,delta:number}>,
 *   summary:string}}
 */
export function compareReports(previous, current) {
  const prev = actionableMap(previous);
  const curr = actionableMap(current);

  const fixed = [...prev.entries()].filter(([k]) => !curr.has(k)).map(([, f]) => f);
  const newFindings = [...curr.entries()].filter(([k]) => !prev.has(k)).map(([, f]) => f);
  const persisting = [...curr.entries()].filter(([k]) => prev.has(k)).map(([, f]) => f);
  const severityChanges = persisting
    .filter((f) => prev.get(findingKey(f)).severity !== f.severity)
    .map((f) => ({
      title: f.title,
      category: f.category,
      from: prev.get(findingKey(f)).severity,
      to: f.severity,
    }));

  const previousScore = scoreOf(previous);
  const currentScore = scoreOf(current);
  const scoreDelta =
    previousScore !== null && currentScore !== null ? currentScore - previousScore : null;

  const previousVerdict = previous?.verdict ?? null;
  const currentVerdict = current?.verdict ?? null;

  const prevCats = new Map((previous?.categories ?? []).map((c) => [c.name, c.score]));
  const categoryDeltas = (current?.categories ?? [])
    .filter((c) => prevCats.has(c.name) && typeof c.score === "number" && typeof prevCats.get(c.name) === "number")
    .map((c) => ({
      name: c.name,
      previous: prevCats.get(c.name),
      current: c.score,
      delta: c.score - prevCats.get(c.name),
    }));

  const parts = [];
  if (scoreDelta !== null) {
    parts.push(
      `Score ${previousScore} -> ${currentScore} (${scoreDelta >= 0 ? "+" : ""}${scoreDelta}).`,
    );
  }
  if (previousVerdict && currentVerdict && previousVerdict !== currentVerdict) {
    parts.push(`Verdict ${previousVerdict} -> ${currentVerdict}.`);
  }
  parts.push(
    `${fixed.length} fixed, ${newFindings.length} new, ${persisting.length} still open.`,
  );

  return {
    previousScore,
    currentScore,
    scoreDelta,
    previousVerdict,
    currentVerdict,
    verdictChanged: Boolean(
      previousVerdict && currentVerdict && previousVerdict !== currentVerdict,
    ),
    fixed,
    newFindings,
    persisting,
    severityChanges,
    categoryDeltas,
    summary: parts.join(" "),
  };
}
