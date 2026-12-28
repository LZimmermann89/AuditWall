/**
 * Reiner Dispatcher der PRIVILEGIERTEN Agent-IPC (OS-Prozess-Erkennung +
 * Projekt-Aufzeichnung + Log-Ordner) — ohne Electron-Import, damit die
 * gesamte Vertrauensgrenze (Zod-Validierung, Fehler-Neutralisierung) unter
 * vitest ohne ein Electron-Fenster prüfbar ist. Der Registrar
 * (`agent-register.ts`) ruft ausschließlich diese Funktion auf.
 *
 * Getrennt von `dispatch.ts` und `setup-dispatch.ts`, weil dies die drei neuen
 * privilegierten Fähigkeiten kapselt (Prozesse lesen, `<projekt>/.claude`
 * schreiben, Ordner öffnen). Die Trennung macht die privilegierte Fläche für
 * Reviews klar abgrenzbar.
 *
 * Ablauf jedes Aufrufs (fail-closed):
 *   1. Unbekannter Kanal            → { ok:false, code:'unknown_channel' }
 *   2. Zod-Validierung schlägt fehl → { ok:false, code:'validation' }
 *      (insbesondere ein untergeschobenes `settingsPath`/`command` → `.strict()`)
 *   3. Projekt nicht in Allowlist   → { ok:false, code:'validation' } (kein Schreiben)
 *   4. Sonstiger Fehler             → { ok:false, code:'error' } (harmlos, KEIN
 *      Stacktrace/Pfad-Leak an den Renderer)
 *   5. Erfolg                       → { ok:true, data }
 */

import { AGENT_IPC, type AgentIpcChannel } from '../shared/channels.js';
import { AGENT_REQUEST_SCHEMAS } from '../shared/schemas.js';
import type {
  IpcResult,
  OpenSessionLogFolderInput,
  SetAutoOpenLogFolderInput,
  SetProjectRecordingInput,
} from '../shared/types.js';
import {
  getAppSettings,
  listRecordableProjects,
  listRunningAgentSessions,
  openSessionLogFolder,
  setAutoOpenLogFolder,
  setProjectRecording,
  ProjectNotAllowedError,
  type AgentContext,
} from './agent-service.js';
import { HookHindernisError } from './hook-command.js';

function ok<T>(data: T): IpcResult<T> {
  return { ok: true, data };
}

function fail(code: string, message: string): IpcResult<never> {
  return { ok: false, error: { code, message } };
}

/** Fail-closed: unbekannte Agent-Kanäle existieren nicht. */
function istAgentKanal(channel: string): channel is AgentIpcChannel {
  return Object.prototype.hasOwnProperty.call(AGENT_REQUEST_SCHEMAS, channel);
}

/**
 * Verarbeitet einen Agent-IPC-Aufruf vollständig validiert. Synchron (die
 * Erkennungs-/Installer-/Öffnen-Aufrufe sind synchron bzw. feuern-und-vergessen);
 * der Registrar verpackt das Ergebnis in das von `ipcRenderer.invoke` erwartete
 * Promise.
 */
export function handleAgentIpc(
  channel: string,
  rawInput: unknown,
  ctx: AgentContext,
): IpcResult<unknown> {
  if (!istAgentKanal(channel)) {
    return fail('unknown_channel', 'Unbekannter Kanal.');
  }

  const schema = AGENT_REQUEST_SCHEMAS[channel];
  const geparst = schema.safeParse(rawInput);
  if (!geparst.success) {
    return fail('validation', 'Ungültige Anfrage an AuditWall.');
  }

  try {
    switch (channel) {
      case AGENT_IPC.getRunningAgentSessions:
        return ok(listRunningAgentSessions(ctx));
      case AGENT_IPC.getRecordableProjects:
        return ok(listRecordableProjects(ctx));
      case AGENT_IPC.setProjectRecording:
        return ok(setProjectRecording(ctx, geparst.data as SetProjectRecordingInput));
      case AGENT_IPC.openSessionLogFolder:
        return ok(openSessionLogFolder(ctx, geparst.data as OpenSessionLogFolderInput));
      case AGENT_IPC.getAppSettings:
        return ok(getAppSettings(ctx));
      case AGENT_IPC.setAutoOpenLogFolder:
        return ok(setAutoOpenLogFolder(ctx, (geparst.data as SetAutoOpenLogFolderInput).enabled));
      default:
        return fail('unknown_channel', 'Unbekannter Kanal.');
    }
  } catch (fehler) {
    if (fehler instanceof ProjectNotAllowedError) {
      // Fail-closed: ein nicht-allowlisteter Projektpfad wird wie eine ungültige
      // Eingabe behandelt (kein Schreiben). Die Meldung trägt KEINEN Pfad.
      return fail('validation', fehler.message);
    }
    // Was dem Hook im Weg steht, soll der Nutzer lesen (Meldung ohne Pfad).
    if (fehler instanceof HookHindernisError) return fail('hook_unavailable', fehler.message);
    // Jeder andere Fehler wird neutralisiert: KEIN interner Pfad, KEIN Stacktrace
    // an den Renderer (harmlose, typisierte Ergebnisse).
    return fail('error', 'Die Anfrage konnte nicht verarbeitet werden.');
  }
}
