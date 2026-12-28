/**
 * Diff-Summarizer.
 *
 * Parst einen Unified-Diff (z. B. aus `git diff`) deterministisch zu einer
 * belegbasierten Zusammenfassung: betroffene Dateien, Änderungsumfang,
 * Umbenennungen und Hinweise auf sensible Bereiche (auth/payment/security/
 * infra/legal im Pfad). Es findet keinerlei Interpretation des Inhalts statt.
 */

import type { DiffFileSummary, DiffSummary } from './types.js';

/**
 * Pfad-Marker, die als sensibler Bereich gelten.
 * Der Vergleich erfolgt als Teilstring auf dem kleingeschriebenen Pfad.
 */
export const SENSITIVE_PATH_MARKERS = ['auth', 'payment', 'security', 'infra', 'legal'] as const;

interface MutableFileEntry {
  path: string;
  additions: number;
  deletions: number;
  renamed_from?: string;
}

/** Entfernt die üblichen `a/`-/`b/`-Präfixe aus Diff-Pfaden. */
function stripDiffPrefix(p: string): string {
  return p.startsWith('a/') || p.startsWith('b/') ? p.slice(2) : p;
}

/** Liefert die sensiblen Marker, die ein Dateieintrag berührt. */
function sensitiveMarkersFor(entry: MutableFileEntry): string[] {
  const haystack = `${entry.path} ${entry.renamed_from ?? ''}`.toLowerCase();
  return SENSITIVE_PATH_MARKERS.filter((marker) => haystack.includes(marker));
}

/**
 * Fasst einen Unified-Diff zusammen.
 *
 * Unterstützt `git diff`-Ausgaben inklusive Umbenennungen (`rename from`/
 * `rename to`), neuen Dateien (`--- /dev/null`) und gelöschten Dateien
 * (`+++ /dev/null`). Kopfzeilen (`+++`/`---`) werden nicht als Änderungen
 * gezählt.
 */
export function summarizeDiff(diffText: string): DiffSummary {
  const files: MutableFileEntry[] = [];
  let current: MutableFileEntry | null = null;
  let hunkSeen = false;

  for (const line of diffText.split('\n')) {
    if (line.startsWith('diff --git ')) {
      const match = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      current = {
        path: match?.[2] ?? match?.[1] ?? '(unbekannter Pfad)',
        additions: 0,
        deletions: 0,
      };
      files.push(current);
      hunkSeen = false;
    } else if (line.startsWith('rename from ') && current !== null) {
      current.renamed_from = line.slice('rename from '.length).trim();
    } else if (line.startsWith('rename to ') && current !== null) {
      current.path = line.slice('rename to '.length).trim();
    } else if (line.startsWith('+++ ')) {
      const p = line.slice(4).trim();
      if (p !== '/dev/null') {
        const cleaned = stripDiffPrefix(p);
        if (current === null) {
          current = { path: cleaned, additions: 0, deletions: 0 };
          files.push(current);
          hunkSeen = false;
        } else {
          current.path = cleaned;
        }
      }
    } else if (line.startsWith('--- ')) {
      // Headerlose Diffs: `---` eröffnet eine neue Datei, wenn noch keine
      // offen ist oder die vorherige bereits Hunks hatte.
      if (current === null || hunkSeen) {
        const p = line.slice(4).trim();
        current = {
          path: p === '/dev/null' ? '' : stripDiffPrefix(p),
          additions: 0,
          deletions: 0,
        };
        files.push(current);
        hunkSeen = false;
      }
    } else if (line.startsWith('@@')) {
      hunkSeen = true;
    } else if (line.startsWith('+')) {
      if (current !== null) {
        current.additions += 1;
      }
    } else if (line.startsWith('-')) {
      if (current !== null) {
        current.deletions += 1;
      }
    }
  }

  const summaries: DiffFileSummary[] = files.map((entry) => {
    const sensitive = sensitiveMarkersFor(entry).length > 0;
    const result: DiffFileSummary = {
      path: entry.path,
      additions: entry.additions,
      deletions: entry.deletions,
      sensitive,
    };
    if (entry.renamed_from !== undefined) {
      result.renamed_from = entry.renamed_from;
    }
    return result;
  });

  const totalAdditions = summaries.reduce((sum, f) => sum + f.additions, 0);
  const totalDeletions = summaries.reduce((sum, f) => sum + f.deletions, 0);
  const renamedCount = summaries.filter((f) => f.renamed_from !== undefined).length;

  let summary: string;
  if (summaries.length === 0) {
    summary = 'Der Diff enthält keine erkennbaren Dateiänderungen.';
  } else {
    const fileWord = summaries.length === 1 ? 'Datei' : 'Dateien';
    const renameNote = renamedCount > 0 ? `, davon ${renamedCount} umbenannt` : '';
    summary = `${summaries.length} ${fileWord} geändert (+${totalAdditions}/-${totalDeletions} Zeilen${renameNote}).`;
  }

  const sensitiveFiles = summaries.filter((f) => f.sensitive);
  const result: DiffSummary = { files: summaries, totalAdditions, totalDeletions, summary };
  if (sensitiveFiles.length > 0) {
    const markers = [...new Set(files.flatMap((entry) => sensitiveMarkersFor(entry)))];
    const paths = sensitiveFiles.map((f) => `„${f.path}“`).join(', ');
    result.hint = `Hinweis: Änderungen berühren laut Dateipfaden potenziell sensible Bereiche (${markers.join(', ')}): ${paths}.`;
  }
  return result;
}
