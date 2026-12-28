/**
 * App-Einstellungen von AuditWall, contained in
 * `<root>/.auditwall/app-settings.json` — ohne Electron-Import, damit
 * Lesen/Schreiben unter vitest ohne ein Electron-Fenster prüfbar ist.
 *
 * Getrennt von `.auditwall/config.json` (dem signaturrelevanten Audit-Config des
 * `@auditwall/audit-store`), damit reine UI-Einstellungen dessen strenges Schema
 * nicht aufweichen. Der Schreibvorgang ist pfad-contained: die
 * Datei liegt INNERHALB der Audit-Wurzel, geprüft über `assertInsideRoot`.
 *
 * Fail-safe: fehlt oder ist die Datei kaputt, gelten die Defaults (kein Wurf,
 * kein Schreiben beim Lesen).
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { z } from 'zod';

import { configDir, ordnerAnlegen, writeDateiSicher } from '@auditwall/audit-store';

import type { AppSettings } from '../shared/types.js';
import { assertInsideRoot } from './path-guard.js';

/** Default: Log-Ordner bei Sitzungsende automatisch öffnen (an). */
export const DEFAULT_APP_SETTINGS: AppSettings = {
  autoOpenLogFolderOnFinalize: true,
};

/** Zod-Schema der `app-settings.json` (tolerant: unbekannte Felder werden verworfen). */
const appSettingsSchema = z.object({
  autoOpenLogFolderOnFinalize: z.boolean(),
});

/** Pfad der App-Einstellungsdatei innerhalb der Audit-Wurzel. */
function appSettingsPath(root: string): string {
  return path.join(configDir(root), 'app-settings.json');
}

/**
 * Liest die App-Einstellungen fail-safe. Fehlt/kaputt → {@link DEFAULT_APP_SETTINGS}
 * (keine Ausnahme, kein Schreiben). Fehlende Einzelfelder werden aus den Defaults
 * ergänzt.
 */
export function loadAppSettings(root: string): AppSettings {
  const pfad = appSettingsPath(root);
  if (!existsSync(pfad)) {
    return { ...DEFAULT_APP_SETTINGS };
  }
  try {
    const roh: unknown = JSON.parse(readFileSync(pfad, 'utf8'));
    const geparst = appSettingsSchema.partial().safeParse(roh);
    if (!geparst.success) {
      return { ...DEFAULT_APP_SETTINGS };
    }
    return {
      autoOpenLogFolderOnFinalize:
        geparst.data.autoOpenLogFolderOnFinalize ??
        DEFAULT_APP_SETTINGS.autoOpenLogFolderOnFinalize,
    };
  } catch {
    return { ...DEFAULT_APP_SETTINGS };
  }
}

/**
 * Setzt „Log-Ordner bei Sitzungsende automatisch öffnen" contained und bewahrt
 * die übrigen Felder. Liefert die neuen Einstellungen.
 */
export function setAutoOpenLogFolder(root: string, enabled: boolean): AppSettings {
  const dir = configDir(root);
  ordnerAnlegen(dir);
  // Containment: die Einstellungsdatei liegt INNERHALB der Audit-Wurzel.
  assertInsideRoot(dir, root);
  const next: AppSettings = { ...loadAppSettings(root), autoOpenLogFolderOnFinalize: enabled };
  writeDateiSicher(appSettingsPath(root), `${JSON.stringify(next, null, 2)}\n`);
  return next;
}
