// Scoring for the CLI agent — a plain-JS port of apps/web/src/scoring.ts
// (scoreCategories). The web module is TypeScript and cannot be imported
// from the dependency-free Node agent, so the rules are duplicated here
// and must stay in sync with it:
//
//   deduction: critical 60, high 25, medium 10, low 4 (pass/untested 0)
//   verdict:   any Critical OR score < 60 -> "Do Not Launch"
//              score >= 85 -> "Ready", otherwise "Needs Work"
//
// Weights: the web weights (Security 25, Functional 20, Code quality 7,
// Legal 5) are kept verbatim. The CLI adds the sandbox categories the web
// static audit never produces (Endpoint Security, Performance,
// Accessibility, SEO, Best Practices, Disaster Recovery) so runtime
// findings also move the score; the deduction and verdict rules above are
// unchanged.
export const DEDUCT = { critical: 60, high: 25, medium: 10, low: 4 };

export const WEIGHTS = {
  Security: 25,
  Functional: 20,
  'Endpoint Security': 10,
  Performance: 10,
  'Code quality': 7,
  Legal: 5,
  Accessibility: 5,
  SEO: 5,
  'Disaster Recovery': 5,
  'Best Practices': 3,
};

export function verdictFor(score, findings = []) {
  const hasCritical = findings.some((f) => f.severity === 'critical');
  if (hasCritical || score < 60) return 'Do Not Launch';
  if (score >= 85) return 'Ready';
  return 'Needs Work';
}

export function scoreCategories(findings = [], weights = WEIGHTS) {
  const categories = Object.entries(weights).map(([name, weight]) => {
    let score = 100;
    for (const f of findings.filter((x) => x.category === name)) score -= DEDUCT[f.severity] ?? 0;
    return { name, weight, score: Math.max(0, score) };
  });
  const totalWeight = categories.reduce((n, c) => n + c.weight, 0) || 1;
  const score = Math.round(categories.reduce((n, c) => n + c.score * c.weight, 0) / totalWeight);
  return { categories, score, verdict: verdictFor(score, findings) };
}
