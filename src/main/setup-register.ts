/**
 * Verdrahtet die PRIVILEGIERTEN Setup-Kanäle mit dem reinen Setup-Dispatcher
 * (`setup-dispatch.ts`). Jeder Kanal läuft über `ipcMain.handle` und delegiert
 * an `handleSetupIpc`, das die Zod-Validierung und die Fehler-Neutralisierung
 * übernimmt. Diese Datei importiert Electron und wird daher nicht getestet; die
 * gesamte prüfbare Logik liegt in `setup-dispatch.ts` und `setup-service.ts`.
 *
 * Der {@link SetupContext} wird vom Bootstrap (`main.ts`) AUSSCHLIESSLICH aus
 * `os.homedir()`/`process.cwd()`/`process.execPath` und dem gebündelten
 * Hook-Skript-Pfad zusammengesetzt — nie aus Renderer-Eingaben.
 */

import { ipcMain } from 'electron';

import { SETUP_REQUEST_SCHEMAS } from '../shared/schemas.js';
import { handleSetupIpc } from './setup-dispatch.js';
import type { SetupContext } from './setup-service.js';

/** Registriert für jeden Setup-Kanal einen validierenden Handler. */
export function registerSetupIpcHandlers(ctx: SetupContext): void {
  for (const channel of Object.keys(SETUP_REQUEST_SCHEMAS)) {
    ipcMain.handle(channel, (_event, rawInput: unknown) => handleSetupIpc(channel, rawInput, ctx));
  }
}
