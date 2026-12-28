/**
 * Explainer-Einstiegspunkt.
 *
 * `explain()` wendet die erste passende Regel des deterministischen
 * Regelwerks an und reichert das Ergebnis — sofern Belege vorliegen —
 * mit Diff- und Test-Zusammenfassung, Fehler- und Dauer-Angaben an.
 * `basis` nennt immer die tatsächlich verwendeten Belegquellen.
 */

import { summarizeDiff } from './diff-summarizer.js';
import { findTemplate } from './templates.js';
import { summarizeTestOutput } from './test-summarizer.js';
import type { DiffSummary, ExplainInput, Explanation } from './types.js';

/** Stellt deterministisch sicher, dass ein Textbaustein als Satz endet. */
function asSentence(text: string): string {
  const trimmed = text.trim();
  return /[.!?]$/.test(trimmed) ? trimmed : `${trimmed}.`;
}

/**
 * Erzeugt eine deterministische, belegbasierte Erklärung für ein Event.
 *
 * Es werden ausschließlich die übergebenen Belege verwendet — keine
 * Spekulation über Motive oder „Gedanken“ der KI.
 */
export function explain(input: ExplainInput): Explanation {
  const template = findTemplate(input);
  const rendered = template.render(input);
  const parts: string[] = [asSentence(rendered.summary)];
  const basis: string[] = [...rendered.basis];

  // Diff-Anreicherung: roher Unified-Diff oder vorberechnete Zusammenfassung.
  if (input.diff_stats !== undefined) {
    const diff: DiffSummary =
      typeof input.diff_stats === 'string' ? summarizeDiff(input.diff_stats) : input.diff_stats;
    if (diff.files.length > 0) {
      parts.push(asSentence(diff.summary));
      if (diff.hint !== undefined) {
        parts.push(asSentence(diff.hint));
      }
      basis.push('diff');
    }
  }

  // Test-Anreicherung: nur bei erkanntem Test-Kommando und vorhandener Ausgabe.
  if (
    template.id === 'test-command' &&
    input.stdout_preview !== undefined &&
    input.stdout_preview.trim() !== ''
  ) {
    const tests = summarizeTestOutput(input.stdout_preview, input.exit_code);
    parts.push(asSentence(tests.summary));
    basis.push('stdout');
    if (input.exit_code !== undefined) {
      basis.push('exit_code');
    }
  }

  // Tool-Fehler: Ereignistyp als Beleg benennen, stderr-Beleg ausweisen.
  if (input.event_type === 'tool.error') {
    if (input.exit_code === undefined) {
      parts.push('Das Tool meldete einen Fehler (Ereignistyp „tool.error“).');
    }
    basis.push('event_type');
    if (input.stderr_preview !== undefined && input.stderr_preview.trim() !== '') {
      parts.push('Eine Fehlerausgabe (stderr) wurde aufgezeichnet.');
      basis.push('stderr');
    }
  }

  // Dauer: nur nennen, wenn tatsächlich gemessen.
  if (input.duration_ms !== undefined) {
    parts.push(`Dauer laut Zeitmessung: ${input.duration_ms} ms.`);
    basis.push('duration_ms');
  }

  return { summary: parts.join(' '), basis: [...new Set(basis)] };
}
