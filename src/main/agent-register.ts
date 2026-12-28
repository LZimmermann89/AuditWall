/**
 * Verdrahtet die PRIVILEGIERTEN Agent-Kanäle mit dem reinen Agent-Dispatcher
 * (`agent-dispatch.ts`). Jeder Kanal läuft über `ipcMain.handle` und delegiert an
 * `handleAgentIpc`, das die Zod-Validierung, die Allowlist-/Containment-Prüfung
 * und die Fehler-Neutralisierung übernimmt. Diese Datei importiert Electron und
 * wird daher nicht getestet; die gesamte prüfbare Logik liegt in
 * `agent-dispatch.ts`, `agent-service.ts` und `process-scan.ts`.
 *
 * Der {@link AgentContext} wird vom Bootstrap (`main.ts`) AUSSCHLIESSLICH aus
 * fixierten Main-Werten (Audit-Root, node-Interpreter, gebündeltes Hook-Skript,
 * realer Prozess-Scanner, `shell.openPath`) zusammengesetzt — nie aus
 * Renderer-Eingaben.
 */

import { ipcMain } from 'electron';

import { AGENT_REQUEST_SCHEMAS } from '../shared/schemas.js';
import { handleAgentIpc } from './agent-dispatch.js';
import type { AgentContext } from './agent-service.js';

/** Registriert für jeden Agent-Kanal einen validierenden Handler. */
export function registerAgentIpcHandlers(ctx: AgentContext): void {
  for (const channel of Object.keys(AGENT_REQUEST_SCHEMAS)) {
    ipcMain.handle(channel, (_event, rawInput: unknown) => handleAgentIpc(channel, rawInput, ctx));
  }
}
