/**
 * Baut das Kommando des Aufzeichnungs-Hooks, für den Einrichtungs-Assistenten
 * (`setup-service.ts`) und die Projekt-Aufzeichnung (`agent-service.ts`). Ohne
 * Electron-Import, damit es ohne Fenster testbar bleibt.
 *
 * Das Kommando kommt NIE vom Renderer. Es entsteht hier aus Werten, die der
 * Main-Prozess festlegt: dem gefundenen Node und dem Hook-Skript der App.
 */

import path from 'node:path';

import { NODE_MINDESTFASSUNG, type NodeFund } from './node-interpreter.js';

/** Woraus das Hook-Kommando entsteht. */
export interface HookGrundlage extends NodeFund {
  /**
   * Absoluter Pfad des Hook-Skripts der App. Am Dateinamen `auditwall-hook.mjs`
   * erkennen die Installer ihre eigenen Einträge.
   */
  hookScriptPath: string;
}

/** Der Hook lässt sich nicht einrichten. Die Meldung ist für die Oberfläche bestimmt. */
export class HookHindernisError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HookHindernisError';
  }
}

/** Was dem Einrichten des Hooks im Weg steht, samt Ausweg; `null`, wenn nichts. */
export function hookHindernis(grundlage: HookGrundlage): string | null {
  // Eine geladene App, die noch nicht verschoben wurde, startet macOS aus einem
  // Ordner, den es nach dem Beenden nicht mehr gibt.
  if (grundlage.hookScriptPath.includes('/AppTranslocation/')) {
    return (
      'macOS hat AuditWall an einem vorläufigen Ort gestartet, den es nach dem Beenden nicht ' +
      'mehr gibt. Beende AuditWall, verschiebe die App in den Ordner „Programme“ und öffne sie dort.'
    );
  }
  if (grundlage.nodePath !== null) return null;
  return grundlage.nodeZuAlt === null
    ? `Für die Aufzeichnung braucht AuditWall Node.js ab Version ${NODE_MINDESTFASSUNG}. Auf ` +
        'diesem Rechner wurde es nicht gefunden. Installiere Node.js und starte AuditWall neu.'
    : `Für die Aufzeichnung braucht AuditWall Node.js ab Version ${NODE_MINDESTFASSUNG}. Gefunden ` +
        `wurde nur Version ${grundlage.nodeZuAlt}. Aktualisiere Node.js und starte AuditWall neu.`;
}

/**
 * Baut das vollständige Hook-Kommando mit absoluten Pfaden. Schrägstriche gelten
 * auch unter Windows, daran erkennen die Installer das Skript auf jedem System.
 *
 * Wirft {@link HookHindernisError}, wenn der Hook nicht laufen könnte: Lieber kein
 * Eintrag als einer, der still nichts aufzeichnet.
 */
export function buildHookCommand(grundlage: HookGrundlage, codex: boolean): string {
  const hindernis = hookHindernis(grundlage);
  if (hindernis !== null) throw new HookHindernisError(hindernis);
  const skript = grundlage.hookScriptPath.split(path.sep).join('/');
  return `"${grundlage.nodePath}" "${skript}"${codex ? ' --codex' : ''}`;
}
