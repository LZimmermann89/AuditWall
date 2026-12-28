/**
 * Reine Render-Helfer für den Integritäts-/Hash-Ketten-Status einer Session
 * („Eine manipulierte Session wird in der UI sichtbar
 * als ‚Hash-Kette ungültig' markiert"). ohne Preact-/DOM-Abhängigkeit,
 * damit die Ausweisung des Zustands als reine Funktion unter vitest prüfbar ist.
 *
 * Sprache bleibt ehrlich: „tamper-evident, nicht manipulationssicher" — die
 * Prüfung MACHT eine Manipulation sichtbar, verhindert sie nicht.
 */

import type { SessionListItem, VerifyResult } from '../shared/types.js';
import { hashKettenKlasse, hashKettenLabel } from '../shared/verify-label.js';

export { hashKettenKlasse, hashKettenLabel } from '../shared/verify-label.js';

/** Aufbereiteter Befund der Integritätsprüfung für die Detail-/Timeline-Ansicht. */
export interface VerifyBefund {
  /** Gesamturteil (Hash-Kette UND — falls finalisiert — Manifest-Datei-Hashes). */
  valide: boolean;
  /** Festes Label „Hash-Kette gültig"/„Hash-Kette ungültig". */
  label: string;
  /** CSS-Statusklasse (ok/fehler). */
  cssKlasse: string;
  /** Menschenlesbare Begründungszeilen (leer, wenn gültig). */
  begruendungen: string[];
}

/**
 * Formt ein {@link VerifyResult} (aus dem echten `verifySession`-IPC-Handler) zu
 * einem ehrlichen, anzeigefertigen Befund. Ein ungültiges Ergebnis wird IMMER
 * als „Hash-Kette ungültig" ausgewiesen; die Gründe (gebrochene Kette und/oder
 * abweichende Manifest-Datei-Hashes) werden ohne Pfad-Leak beschrieben.
 */
export function verifyBefund(result: VerifyResult): VerifyBefund {
  const begruendungen: string[] = [];
  if (result.reason !== null) {
    const stelle = result.brokenAtIndex !== null ? ` (Ereignis-Index ${result.brokenAtIndex})` : '';
    begruendungen.push(`Hash-Kette gebrochen${stelle}: ${result.reason}`);
  }
  if (result.manifestChecked && !result.manifestValid) {
    const anzahl = result.manifestMismatches.length;
    begruendungen.push(
      anzahl > 0
        ? `${anzahl} Manifest-Datei-Hash(es) weichen ab: ${result.manifestMismatches.join(', ')}`
        : 'Manifest-Datei-Hashes weichen ab.',
    );
  }
  return {
    valide: result.valid,
    label: hashKettenLabel(result.valid),
    cssKlasse: hashKettenKlasse(result.valid),
    begruendungen,
  };
}

/**
 * Ausformulierte Vorlese-Beschriftung (aria-label) der Hash-Ketten-Zelle einer
 * Session in der Liste — damit Screenreader den Zustand als vollen Satz
 * („Hash-Kette ungültig") erfassen, nicht nur das Wort „ungültig".
 */
export function sessionHashKettenAria(session: SessionListItem): string {
  if (!session.manifestOk) {
    return 'Manifest unlesbar: Integrität nicht prüfbar';
  }
  return hashKettenLabel(session.chainValid);
}
