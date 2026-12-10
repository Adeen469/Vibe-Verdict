# Report — Phase 4

Report outputs. Plain `.mjs`, no dependencies, browser + Node compatible.
Input findings use the Phase 1 shape `{category, severity, title, evidence, fix}`.

## Modules

- `src/fix-prompt.mjs` — templated AI fix prompts (no LLM):
  `generateFixPrompt(finding, {target?, stack?})` (issue + evidence + required
  fix + guardrail rules + done-when; `pass` → `""`, `untested` → manual-verify
  prompt), `buildFixPromptPack(findings)` (actionable only, worst first),
  `generateFixPrompts(findings)` (single copy-paste text). Evidence is
  length-capped and code-fence-defused so audited-site text cannot break the
  prompt structure.
- `src/compare.mjs` — `compareReports(previous, current)` for re-tests:
  score delta, verdict change, fixed / new / persisting findings, severity
  changes, per-category deltas, one-line summary. Accepts report objects or
  bare findings arrays; identity is category + normalised title.
- `src/pdf.mjs` — `generatePdf(reportOrText)` → `Uint8Array` of valid PDF 1.4
  bytes (client-side, no deps): Helvetica/A4, wrapping, pagination, proper
  literal-string escaping, non-WinAnsi transliteration, exact xref offsets.
  `formatReportText(report)` is the shared plain-text rendering (PDF/email).

## Tests

```sh
npm test   # node --test
```
