import type { Finding } from "./types";

const DEDUCT: Record<string, number> = { critical: 60, high: 25, medium: 10, low: 4 };

export function scoreCategories(
  findings: Finding[],
  weights: Record<string, number>,
): { categories: { name: string; score: number; weight: number }[]; score: number; verdict: "Ready" | "Needs Work" | "Do Not Launch" } {
  const categories = Object.entries(weights).map(([name, weight]) => {
    let score = 100;
    for (const f of findings.filter((x) => x.category === name))
      score -= DEDUCT[f.severity] ?? 0;
    return { name, weight, score: Math.max(0, score) };
  });
  const totalWeight = categories.reduce((n, c) => n + c.weight, 0) || 1;
  const score = Math.round(categories.reduce((n, c) => n + c.score * c.weight, 0) / totalWeight);
  const hasCritical = findings.some((f) => f.severity === "critical");
  const verdict = hasCritical || score < 60 ? "Do Not Launch" : score >= 85 ? "Ready" : "Needs Work";
  return { categories, score, verdict };
}
