/**
 * Liest aus den Einstellungsdateien der Agenten, ob AuditWall dort eingetragen ist
 * und ob es noch gibt, was der Eintrag startet. Schreibt nichts.
 */

import { readFileSync } from 'node:fs';

import { hooksInstalled, missingInstalledHookFiles } from '@auditwall/audit-store';

/** Zustand der auditwall-Hooks in einer Einstellungsdatei. */
export interface HookEintrag {
  installed: boolean;
  /** Programm oder Skript des Hooks fehlt: Es wird nichts aufgezeichnet. */
  broken: boolean;
}

/** Fehlt die Datei oder ist sie kaputt, gilt: kein Hook. */
export function hookEintrag(settingsPath: string): HookEintrag {
  try {
    const inhalt: unknown = JSON.parse(readFileSync(settingsPath, 'utf8'));
    return {
      installed: hooksInstalled(inhalt),
      broken: missingInstalledHookFiles(inhalt).length > 0,
    };
  } catch {
    return { installed: false, broken: false };
  }
}
