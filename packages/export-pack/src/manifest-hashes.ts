/**
 * Geteilte Prüfung der im Manifest verankerten Datei-Hashes.
 *
 * Dieselbe Logik nutzen `auditwall verify <session>` (Datei-Leser von der
 * Platte) UND `auditwall verify --pack <zip>` (Leser über die in den Speicher
 * entpackten Pack-Einträge). Statt die Prüfung zu duplizieren, teilen sich
 * beide {@link verifyManifestFileHashes}.
 */

import { createHash } from 'node:crypto';

import type { SessionFileReader, SessionManifest } from '@auditwall/audit-store';

/** Ergebnis der Manifest-Datei-Hash-Prüfung. */
export interface ManifestHashCheck {
  /** Anzahl geprüfter Datei-Hashes. */
  checked: number;
  /** Deutsche Beschreibungen der Abweichungen (leer = alles korrekt). */
  mismatches: string[];
  /** true, wenn die Session finalisiert ist und Datei-Hashes geprüft wurden. */
  finalized: boolean;
}

function sha256Buffer(bytes: Buffer): string {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

/**
 * Rechnet die im Manifest hinterlegten Datei-Hashes gegen die tatsächlichen
 * Inhalte nach. `read(name)` liefert die Bytes einer Session-Datei oder `null`.
 *
 * - Offene Session mit Datei-Hashes → Downgrade-Verdacht (finalized_at wurde
 *   vermutlich nachträglich entfernt).
 * - Offene Session ohne Datei-Hashes → nichts zu prüfen.
 * - Finalisierte Session → jeder Hash wird nachgerechnet.
 */
export function verifyManifestFileHashes(
  manifest: SessionManifest,
  read: SessionFileReader,
): ManifestHashCheck {
  const dateien = Object.entries(manifest.files);
  if (manifest.finalized_at === null) {
    if (dateien.length > 0) {
      return {
        checked: dateien.length,
        mismatches: [
          'manifest.json: Session ist als offen markiert (finalized_at = null), enthält aber ' +
            'bereits Datei-Hashes der Finalisierung: möglicher Downgrade-Angriff',
        ],
        finalized: false,
      };
    }
    return { checked: 0, mismatches: [], finalized: false };
  }
  if (dateien.length === 0) {
    return { checked: 0, mismatches: [], finalized: false };
  }
  const mismatches: string[] = [];
  for (const [datei, erwartet] of dateien) {
    const bytes = read(datei);
    if (bytes === null) {
      mismatches.push(`${datei}: Datei fehlt`);
      continue;
    }
    if (sha256Buffer(bytes) !== erwartet) {
      mismatches.push(`${datei}: Hash weicht vom Manifest ab`);
    }
  }
  return { checked: dateien.length, mismatches, finalized: true };
}
