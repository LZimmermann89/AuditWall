/**
 * Reiner Dispatcher der PRIVILEGIERTEN Setup-IPC — ohne
 * Electron-Import, damit die gesamte Vertrauensgrenze (Zod-Validierung,
 * Fehler-Neutralisierung) unter vitest ohne ein Electron-Fenster testbar ist.
 * Der Electron-seitige Registrar (`setup-register.ts`) ruft ausschließlich diese
 * Funktion auf.
 *
 * Getrennt von `dispatch.ts`, weil dies die EINZIGE Stelle ist, an der die App
 * aus dem Audit-Root-Containment ausbricht (Schreiben in ~/.claude bzw. .codex).
 * Die Trennung macht die privilegierte Fläche für Reviews klar abgrenzbar.
 *
 * Ablauf jedes Aufrufs (fail-closed):
 *   1. Unbekannter Kanal            → { ok:false, code:'unknown_channel' }
 *   2. Zod-Validierung schlägt fehl → { ok:false, code:'validation' }
 *      (insbesondere ein untergeschobenes `settingsPath`/`command` → `.strict()`)
 *   3. Sonstiger Fehler             → { ok:false, code:'error' } (harmlos, KEIN
 *      Stacktrace/Pfad-Leak an den Renderer)
 *   4. Erfolg                       → { ok:true, data }
 */

import { SETUP_IPC, type SetupIpcChannel } from '../shared/channels.js';
import { SETUP_REQUEST_SCHEMAS } from '../shared/schemas.js';
import type { IpcResult, SetAdapterEnabledInput, SetRedactionInput } from '../shared/types.js';
import { HookHindernisError } from './hook-command.js';
import {
  getSetupStatus,
  runSetupSelftest,
  setAdapterEnabled,
  setRedactionMode,
  type SetupContext,
} from './setup-service.js';

function ok<T>(data: T): IpcResult<T> {
  return { ok: true, data };
}

function fail(code: string, message: string): IpcResult<never> {
  return { ok: false, error: { code, message } };
}

/** Fail-closed: unbekannte Setup-Kanäle existieren nicht. */
function istSetupKanal(channel: string): channel is SetupIpcChannel {
  return Object.prototype.hasOwnProperty.call(SETUP_REQUEST_SCHEMAS, channel);
}

/**
 * Verarbeitet einen Setup-IPC-Aufruf vollständig validiert. Synchron (die
 * Installer/Config-Schreibvorgänge sind synchron); der Registrar verpackt das
 * Ergebnis in das von `ipcRenderer.invoke` erwartete Promise.
 */
export function handleSetupIpc(
  channel: string,
  rawInput: unknown,
  ctx: SetupContext,
): IpcResult<unknown> {
  if (!istSetupKanal(channel)) {
    return fail('unknown_channel', 'Unbekannter Kanal.');
  }

  const schema = SETUP_REQUEST_SCHEMAS[channel];
  const geparst = schema.safeParse(rawInput);
  if (!geparst.success) {
    return fail('validation', 'Ungültige Anfrage an AuditWall.');
  }

  try {
    switch (channel) {
      case SETUP_IPC.getSetupStatus:
        return ok(getSetupStatus(ctx));
      case SETUP_IPC.setAdapterEnabled:
        return ok(setAdapterEnabled(ctx, geparst.data as SetAdapterEnabledInput));
      case SETUP_IPC.runSelftest:
        return ok(runSetupSelftest());
      case SETUP_IPC.setRedactionMode:
        return ok(setRedactionMode(ctx, geparst.data as SetRedactionInput));
      default:
        return fail('unknown_channel', 'Unbekannter Kanal.');
    }
  } catch (fehler) {
    // Was dem Hook im Weg steht, soll der Nutzer lesen (Meldung ohne Pfad).
    if (fehler instanceof HookHindernisError) return fail('hook_unavailable', fehler.message);
    // Jeder andere Fehler (z. B. kaputte Zieldatei) wird neutralisiert: KEIN interner
    // Pfad, KEIN Stacktrace an den Renderer (harmlose, typisierte
    // Ergebnisse). Die Installer verändern eine kaputte Datei ohnehin nicht.
    return fail('error', 'Die Anfrage konnte nicht verarbeitet werden.');
  }
}
