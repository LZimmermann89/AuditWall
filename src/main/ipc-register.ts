/**
 * Verdrahtet die IPC-Kanäle mit dem reinen Dispatcher (`dispatch.ts`).
 *
 * Jeder Kanal läuft über `ipcMain.handle` und delegiert an `handleIpc`, das die
 * Zod-Validierung, das Pfad-Containment und die Fehler-Neutralisierung
 * übernimmt. Diese Datei importiert Electron und wird daher nicht getestet;
 * die gesamte prüfbare Logik liegt in `dispatch.ts`.
 */

import { ipcMain } from 'electron';

import { REQUEST_SCHEMAS } from '../shared/schemas.js';
import { handleIpc, type DispatchDeps } from './dispatch.js';

/** Registriert für jeden bekannten Kanal einen validierenden Handler. */
export function registerIpcHandlers(deps: DispatchDeps): void {
  for (const channel of Object.keys(REQUEST_SCHEMAS)) {
    ipcMain.handle(channel, (_event, rawInput: unknown) => handleIpc(channel, rawInput, deps));
  }
}
