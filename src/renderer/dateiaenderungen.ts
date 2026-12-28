/**
 * Beschriftungen für die Dateien, die sich während einer Aktion geändert haben.
 */

import type { FileChanges } from '../shared/types.js';

const ART = { created: 'neu', modified: 'geändert', deleted: 'gelöscht' } as const;

/** Eine Zeile je Datei, z. B. „src/a.ts (geändert, schon vorher bearbeitet)“. */
export function dateiZeile(datei: FileChanges['files'][number]): string {
  const vorher = datei.changedBefore ? ', schon vorher bearbeitet' : '';
  return `${datei.path} (${ART[datei.change]}${vorher})`;
}

/** Ein Satz über Anzahl und Vergleichsstand. */
export function dateiAenderungenText(aenderungen: FileChanges): string {
  const { total, files, seitVorDerAktion } = aenderungen;
  if (total === 0) {
    return seitVorDerAktion
      ? 'Während der Aktion hat sich keine Datei geändert.'
      : 'Keine Datei weicht vom letzten Commit ab.';
  }
  const anzahl = total === 1 ? '1 Datei' : `${total} Dateien`;
  const rest =
    files.length === 0
      ? ' Die Namen stehen im Minimalmodus nicht in der Akte.'
      : files.length < total
        ? ` Genannt sind die ersten ${files.length}.`
        : '';
  return seitVorDerAktion
    ? `Während der Aktion geändert: ${anzahl}.${rest}`
    : `Seit dem letzten Commit geändert: ${anzahl}. Der Stand vor der Aktion fehlt, darum kann auch Früheres dabei sein.${rest}`;
}
