/**
 * Strukturelle Typen des Explainers.
 *
 * OHNE Imports aus anderen @auditwall-Paketen gehalten:
 * Die CLI mappt normalisierte Events später selbst auf `ExplainInput`
 * (strukturelle Typung, keine Paket-Kopplung).
 */

/**
 * Zulässige Belegquellen für `explanation.basis`.
 *
 * Jede Erklärung nennt hier die Quellen, aus denen sie tatsächlich
 * abgeleitet wurde — niemals erfundene „Gedanken“ des Modells.
 */
export const EXPLANATION_SOURCES = [
  'event_type',
  'tool_name',
  'tool_input.command',
  'tool_input.description',
  'file_paths',
  'exit_code',
  'stdout',
  'stderr',
  'diff',
  'duration_ms',
  'start.source',
  'start.continues',
] as const;

/** Eine gültige Belegquelle für Erklärungen (`explanation.basis`). */
export type ExplanationSource = (typeof EXPLANATION_SOURCES)[number];

/**
 * Eingabe für den Explainer.
 *
 * Alle Felder außer `event_type` sind optional, weil je nach Event-Typ
 * und Agent unterschiedlich viele Belege vorliegen. Der Explainer nutzt
 * ausschließlich die tatsächlich vorhandenen Felder.
 */
export interface ExplainInput {
  /** Normalisierter Event-Typ, z. B. `tool.post` oder `session.start`. */
  event_type: string;
  /** Vom Agenten gemeldeter Anlass eines Sitzungsbeginns. */
  start_source?: string;
  /** Name des ausgeführten Tools, z. B. `Bash`, `Read`, `Edit`. */
  tool_name?: string;
  /** Ausgeführtes Shell-Kommando (redigiert), falls vorhanden. */
  command?: string;
  /** Vom Agenten mitgelieferte Tool-Beschreibung, falls vorhanden. */
  description?: string;
  /** Exit-Code des Kommandos, falls vorhanden. */
  exit_code?: number;
  /** Auszug aus stdout (redigiert), falls vorhanden. */
  stdout_preview?: string;
  /** Auszug aus stderr (redigiert), falls vorhanden. */
  stderr_preview?: string;
  /** Vom Tool-Call betroffene Dateipfade, falls vorhanden. */
  file_paths?: string[];
  /**
   * Diff-Beleg: entweder ein roher Unified-Diff-Text oder eine bereits
   * mit `summarizeDiff()` berechnete Zusammenfassung.
   */
  diff_stats?: string | DiffSummary;
  /** Dauer des Tool-Calls in Millisekunden, falls gemessen. */
  duration_ms?: number;
}

/** Ergebnis des Explainers: deutscher Erklärungssatz plus Belegquellen. */
export interface Explanation {
  /** Deterministisch erzeugte, belegbasierte Erklärung (deutsch). */
  summary: string;
  /** Verwendete Belegquellen (Teilmenge von `EXPLANATION_SOURCES`). */
  basis: string[];
}

/** Eine Regel des deterministischen Regelwerks (geordnete Liste). */
export interface ExplanationTemplate {
  /** Stabile Regel-Kennung, z. B. `test-command`. */
  id: string;
  /** Prüft rein strukturell, ob die Regel auf die Eingabe passt. */
  matcher: (input: ExplainInput) => boolean;
  /** Erzeugt die belegbasierte Erklärung für die Eingabe. */
  render: (input: ExplainInput) => Explanation;
}

/** Zusammenfassung einer einzelnen Datei innerhalb eines Unified-Diffs. */
export interface DiffFileSummary {
  /** Pfad der Datei (bei Umbenennung: neuer Pfad). */
  path: string;
  /** Anzahl hinzugefügter Zeilen. */
  additions: number;
  /** Anzahl entfernter Zeilen. */
  deletions: number;
  /** Alter Pfad bei Umbenennung, sonst nicht gesetzt. */
  renamed_from?: string;
  /** true, wenn der Pfad einen sensiblen Bereich berührt (auth/payment/…). */
  sensitive: boolean;
}

/** Zusammenfassung eines vollständigen Unified-Diffs. */
export interface DiffSummary {
  /** Alle im Diff erkannten Dateien. */
  files: DiffFileSummary[];
  /** Summe aller hinzugefügten Zeilen. */
  totalAdditions: number;
  /** Summe aller entfernten Zeilen. */
  totalDeletions: number;
  /** Deutscher Zusammenfassungssatz. */
  summary: string;
  /** Hinweis auf berührte sensible Bereiche, falls vorhanden. */
  hint?: string;
}

/** Von `summarizeTestOutput()` erkannte Test-Frameworks. */
export type TestFramework = 'vitest' | 'jest' | 'pytest' | 'go' | 'generic';

/** Zusammenfassung einer Testlauf-Ausgabe. */
export interface TestSummary {
  /** Erkanntes Framework; nicht gesetzt, wenn die Ausgabe unbekannt ist. */
  framework?: TestFramework;
  /** Anzahl bestandener Tests, falls aus der Ausgabe belegbar. */
  passed?: number;
  /** Anzahl fehlgeschlagener Tests, falls aus der Ausgabe belegbar. */
  failed?: number;
  /** Anzahl übersprungener Tests, falls aus der Ausgabe belegbar. */
  skipped?: number;
  /** Deutscher Zusammenfassungssatz, z. B. „12 Tests bestanden, 1 fehlgeschlagen“. */
  summary: string;
}
