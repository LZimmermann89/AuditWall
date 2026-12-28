/**
 * Redaktions-Protokoll und -Report.
 *
 * - {@link buildRedactionEntries}: erzeugt Einträge für `redactions.jsonl`
 *   ({event_id, pattern_id, severity, location, timestamp}) — niemals das
 *   Secret selbst.
 * - {@link generateRedactionReport}: deutscher Markdown-Report für
 *   `evidence/redaction-reports/`.
 */

import { mkdirSync } from 'node:fs';
import path from 'node:path';

import { writeDateiSicher } from './fs-guards.js';
import { getSecretPattern, type SecretSeverity } from './patterns.js';
import { SENSITIVE_KEY_VALUE_PATTERN_ID, type RedactionFinding } from './redact.js';

/** Ein Eintrag für `redactions.jsonl` — ohne den Rohwert. */
export interface RedactionLogEntry {
  event_id: string;
  pattern_id: string;
  severity: SecretSeverity;
  location: string;
  /** Zeitpunkt der Redaktion, ISO-8601 UTC. */
  timestamp: string;
}

/** Unterordner für Redaktionsberichte innerhalb eines Session-Ordners. */
export const REDACTION_REPORTS_SUBDIR = path.join('evidence', 'redaction-reports');

const SEVERITY_LABELS: Record<SecretSeverity, string> = {
  low: 'niedrig',
  medium: 'mittel',
  high: 'hoch',
  critical: 'kritisch',
};

/** Bezeichnung eines Musters; der Schlüsselkontext steht nicht in der Bibliothek. */
function musterName(patternId: string): string {
  if (patternId === SENSITIVE_KEY_VALUE_PATTERN_ID) return 'Wert unter sensiblem Schlüssel';
  return getSecretPattern(patternId)?.name ?? 'unbekanntes Muster';
}

/** Deutsche Bezeichnung eines Schweregrads. */
export function severityLabel(severity: SecretSeverity): string {
  return SEVERITY_LABELS[severity];
}

/**
 * Baut aus Scanner-Funden die Einträge für `redactions.jsonl`.
 * Der `timestamp` ist für alle Einträge identisch (Zeitpunkt der Redaktion);
 * er kann für deterministische Tests explizit übergeben werden.
 */
export function buildRedactionEntries(
  findings: readonly RedactionFinding[],
  eventId: string,
  timestamp: string = new Date().toISOString(),
): RedactionLogEntry[] {
  if (eventId.length === 0) {
    throw new Error('Für Redaktionseinträge ist eine Event-ID erforderlich.');
  }
  return findings.map((finding) => ({
    event_id: eventId,
    pattern_id: finding.pattern_id,
    severity: finding.severity,
    location: finding.location,
    timestamp,
  }));
}

function escapeTableCell(value: string): string {
  return value.replaceAll('|', '\\|').replaceAll('\n', ' ');
}

/**
 * Erzeugt einen deutschen Markdown-Redaktionsbericht aus Einträgen.
 * Der Bericht enthält niemals redigierte Rohwerte — nur Muster, Schweregrad,
 * Fundstelle und Zeitpunkt.
 */
export function generateRedactionReport(
  entries: readonly RedactionLogEntry[],
  generatedAt: string = new Date().toISOString(),
): string {
  const lines: string[] = [
    '# Redaktionsbericht',
    '',
    `Erstellt: ${generatedAt}`,
    `Anzahl Redaktionen: ${entries.length}`,
    '',
  ];

  if (entries.length === 0) {
    lines.push('Keine Redaktionen erforderlich, der Secret-Scanner hat keine Funde gemeldet.', '');
  } else {
    // Zusammenfassung je Muster
    const perPattern = new Map<string, { severity: SecretSeverity; count: number }>();
    for (const entry of entries) {
      const existing = perPattern.get(entry.pattern_id);
      if (existing === undefined) {
        perPattern.set(entry.pattern_id, { severity: entry.severity, count: 1 });
      } else {
        existing.count += 1;
      }
    }

    lines.push(
      '## Zusammenfassung nach Muster',
      '',
      '| Muster-ID | Name | Schweregrad | Anzahl |',
      '| --- | --- | --- | --- |',
    );
    for (const [patternId, summary] of perPattern) {
      const name = musterName(patternId);
      lines.push(
        `| \`${patternId}\` | ${escapeTableCell(name)} | ${severityLabel(summary.severity)} | ${summary.count} |`,
      );
    }

    lines.push(
      '',
      '## Einzelne Redaktionen',
      '',
      '| Event-ID | Muster-ID | Schweregrad | Fundstelle | Zeitpunkt |',
      '| --- | --- | --- | --- | --- |',
    );
    for (const entry of entries) {
      lines.push(
        `| \`${escapeTableCell(entry.event_id)}\` | \`${entry.pattern_id}\` | ` +
          `${severityLabel(entry.severity)} | ${escapeTableCell(entry.location)} | ${entry.timestamp} |`,
      );
    }
    lines.push('');
  }

  lines.push(
    '---',
    '',
    'Hinweis: Dieser Bericht enthält zu keinem Zeitpunkt die redigierten Werte selbst: ',
    'nur Muster, Schweregrad, Fundstelle und Zeitpunkt. Der Secret-Scanner arbeitet ',
    'musterbasiert und konservativ; eine 100%-Erkennung aller Geheimnisse kann kein ',
    'Scanner garantieren (siehe docs/REDAKTION.md).',
    '',
  );

  return lines.join('\n');
}

/**
 * Schreibt einen Redaktionsbericht nach
 * `<sessionDir>/evidence/redaction-reports/<dateiname>`.
 * Liefert den vollständigen Pfad der geschriebenen Datei.
 */
export function writeRedactionReport(
  sessionDir: string,
  entries: readonly RedactionLogEntry[],
  fileName?: string,
): string {
  const generatedAt = new Date().toISOString();
  const safeName = fileName ?? `redaktionsbericht-${generatedAt.replaceAll(':', '-')}.md`;
  if (safeName.includes('/') || safeName.includes('\\') || safeName.includes('..')) {
    throw new Error(`Ungültiger Dateiname für den Redaktionsbericht: "${safeName}".`);
  }
  const dir = path.join(sessionDir, REDACTION_REPORTS_SUBDIR);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const filePath = path.join(dir, safeName);
  writeDateiSicher(filePath, generateRedactionReport(entries, generatedAt));
  return filePath;
}
