/**
 * Reiner IPC-Dispatcher — ohne Electron-Import, damit die komplette
 * Vertrauensgrenze (Zod-Validierung, Pfad-Containment, Fehler-Neutralisierung)
 * unter vitest ohne ein Electron-Fenster testbar ist. Der Electron-seitige
 * Registrar (`ipc-register.ts`) ruft ausschließlich diese Funktion auf.
 *
 * Ablauf jedes Aufrufs (fail-closed):
 *   1. Unbekannter Kanal            → { ok:false, code:'unknown_channel' }
 *   2. Zod-Validierung schlägt fehl → { ok:false, code:'validation' }
 *   3. Pfad-Ausbruch/nicht gefunden → { ok:false, code:'not_found' }
 *   4. Sonstiger Fehler             → { ok:false, code:'error' } (harmlos, KEIN
 *      Stacktrace/Pfad-Leak an den Renderer)
 *   5. Erfolg                       → { ok:true, data }
 */

import { IPC, type IpcChannel } from '../shared/channels.js';
import { REQUEST_SCHEMAS } from '../shared/schemas.js';
import type { ExportRequest, IpcResult, PolicyConfigInput } from '../shared/types.js';
import {
  getBelegInfo,
  getDiffContent,
  getDiffIndex,
  getPolicyView,
  getReadinessView,
  getSelftestInfo,
  getSessionDetail,
  getSessionEvents,
  getWorkspaceItems,
  listSessionItems,
  runExport,
  runSelftestNow,
  savePolicyConfig,
  verifySessionResult,
  type BelegOptions,
} from './audit-service.js';
import { PathContainmentError } from './path-guard.js';

/** Abhängigkeiten des Dispatchers (vom Registrar bzw. Test gesetzt). */
export interface DispatchDeps {
  /** Audit-Wurzelordner (resolveAuditRoot). */
  root: string;
  /** Zusatzinfos für die Beleg-Ansicht (Version, Installationspfad, …). */
  beleg: BelegOptions;
  /**
   * Wanduhr für zeitstempelnde Schreibvorgänge (Policy-Audit). Injizierbar,
   * damit getestete Ausgaben deterministisch bleiben (kein Date.now() im Test).
   */
  now?: () => string;
}

function ok<T>(data: T): IpcResult<T> {
  return { ok: true, data };
}

function fail(code: string, message: string): IpcResult<never> {
  return { ok: false, error: { code, message } };
}

/**
 * Prüft, ob ein String ein bekannter Kanal ist. Fail-closed: unbekannte
 * Kanäle existieren nicht.
 */
function istKanal(channel: string): channel is IpcChannel {
  return Object.prototype.hasOwnProperty.call(REQUEST_SCHEMAS, channel);
}

/**
 * Verarbeitet einen IPC-Aufruf vollständig validiert und pfad-contained.
 * Synchron (alle Datenzugriffe sind synchrone Dateilesevorgänge); der Registrar
 * verpackt das Ergebnis in das von `ipcRenderer.invoke` erwartete Promise.
 */
export function handleIpc(
  channel: string,
  rawInput: unknown,
  deps: DispatchDeps,
): IpcResult<unknown> {
  if (!istKanal(channel)) {
    return fail('unknown_channel', 'Unbekannter Kanal.');
  }

  const schema = REQUEST_SCHEMAS[channel];
  const geparst = schema.safeParse(rawInput);
  if (!geparst.success) {
    return fail('validation', 'Ungültige Anfrage an AuditWall.');
  }
  const input = geparst.data as {
    ref?: string;
    workspace?: string | null;
    diffId?: string;
    config?: PolicyConfigInput;
  };

  try {
    switch (channel) {
      case IPC.listSessions:
        return ok(listSessionItems(deps.root, input.workspace ?? null));
      case IPC.getSession:
        return ok(getSessionDetail(deps.root, input.ref as string));
      case IPC.getEvents:
        return ok(getSessionEvents(deps.root, input.ref as string));
      case IPC.verifySession:
        return ok(verifySessionResult(deps.root, input.ref as string));
      case IPC.getBelegInfo:
        return ok(getBelegInfo(deps.root, deps.beleg));
      case IPC.getWorkspaces:
        return ok(getWorkspaceItems(deps.root));
      case IPC.getPolicy:
        return ok(getPolicyView(deps.root));
      case IPC.getReadiness:
        return ok(getReadinessView(deps.root, input.workspace ?? null));
      case IPC.getSelftestInfo:
        return ok(getSelftestInfo());
      case IPC.getDiffIndex:
        return ok(getDiffIndex(deps.root, input.ref as string));
      case IPC.getDiff:
        return ok(getDiffContent(deps.root, input.ref as string, input.diffId as string));
      case IPC.runSelftest:
        return ok(runSelftestNow());
      case IPC.savePolicy: {
        const jetzt = deps.now ?? (() => new Date().toISOString());
        return ok(savePolicyConfig(deps.root, input.config ?? {}, jetzt()));
      }
      case IPC.runExport: {
        const request = geparst.data as ExportRequest;
        // Rohdaten-Export MUSS ausdrücklich bestätigt sein (fail-closed).
        if (request.kind === 'audit-pack' && request.includeRaw && !request.confirmRaw) {
          return fail('confirmation', 'Der Rohdaten-Export muss ausdrücklich bestätigt werden.');
        }
        return ok(runExport(deps.root, request));
      }
      default:
        return fail('unknown_channel', 'Unbekannter Kanal.');
    }
  } catch (fehler) {
    if (fehler instanceof PathContainmentError) {
      // Enthält KEINEN absoluten Pfad — nur die (validierte) Referenz.
      return fail('not_found', fehler.message);
    }
    // Jeder andere Fehler wird neutralisiert: keine internen Pfade/Stacktraces
    // an den Renderer (harmlose, typisierte Ergebnisse).
    return fail('error', 'Die Anfrage konnte nicht verarbeitet werden.');
  }
}
