/**
 * Reine Helfer des Export-Centers (ohne DOM): Beschriftungen der Exportarten
 * und die Formatierung des (relativen) Ablageorts. Es werden ausschließlich
 * relative, bereits redigierte Pfade angezeigt — nie ein absoluter Pfad.
 */

import type { ExportKind, ExportResult } from '../shared/types.js';

/** Deutsche Beschriftung einer Exportart. */
export function exportArtLabel(kind: ExportKind): string {
  switch (kind) {
    case 'audit-pack':
      return 'Signiertes Audit-Pack (ZIP)';
    case 'management-report':
      return 'Management-Report (HTML + PDF)';
    case 'readiness':
      return 'Audit-Readiness-Report (Markdown + HTML)';
  }
}

/** Kurzbeschreibung einer Exportart. */
export function exportArtBeschreibung(kind: ExportKind): string {
  switch (kind) {
    case 'audit-pack':
      return 'Vollständiges, mit Ed25519 signiertes Paket einer Session.';
    case 'management-report':
      return 'Nicht-technische Zusammenfassung einer Session für Entscheider.';
    case 'readiness':
      return 'Überblick über alle Sessions eines Workspaces (kein Terminal nötig).';
  }
}

/** Formatiert das Export-Ergebnis als lesbaren, pfad-redigierten Statustext. */
export function exportErgebnisText(result: ExportResult): string {
  const roh = result.rawIncluded ? ' (inkl. Rohdaten-Tresor)' : '';
  return `Abgelegt unter „${result.location}"${roh}.`;
}
