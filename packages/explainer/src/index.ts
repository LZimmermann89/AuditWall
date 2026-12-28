/**
 * @auditwall/explainer — deterministische, regelbasierte Erklärungen.
 *
 * Erklärungen entstehen ausschließlich aus beobachtbaren, belegbaren Quellen
 * (Tool-Input, Tool-Beschreibung, Exit-Code, Git-Diff, stdout/stderr,
 * Dateipfade, Dauer) — niemals aus erfundenen „Gedanken“ des Modells.
 * Jede Erklärung liefert `{summary, basis}`; `basis` nennt
 * die tatsächlich verwendeten Belegquellen.
 *
 * Dieses Paket importiert nichts aus anderen @auditwall-Paketen:
 * Die CLI mappt Events strukturell auf `ExplainInput`.
 */

export { explain } from './explain.js';
export { summarizeDiff, SENSITIVE_PATH_MARKERS } from './diff-summarizer.js';
export { summarizeTestOutput } from './test-summarizer.js';
export { TEMPLATES, findTemplate } from './templates.js';
export { EXPLANATION_SOURCES } from './types.js';
export type {
  DiffFileSummary,
  DiffSummary,
  ExplainInput,
  Explanation,
  ExplanationSource,
  ExplanationTemplate,
  TestFramework,
  TestSummary,
} from './types.js';
