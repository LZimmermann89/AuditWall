/**
 * Kern der PRIVILEGIERTEN Agent-IPC (OS-Prozess-Erkennung + Projekt-Aufzeichnung
 * + Log-Ordner) — ohne Electron-Import, damit die gesamte
 * Vertrauensgrenzen-Logik unter vitest ohne ein Electron-Fenster prüfbar ist.
 * Der Registrar (`agent-register.ts`) und der Dispatcher (`agent-dispatch.ts`)
 * rufen ausschließlich diese Funktionen auf.
 *
 * DREI NEUE VERTRAUENSGRENZEN — hier durchgesetzt:
 *
 *  (1) OS-PROZESS-ERKENNUNG (read-only): läuft ausschließlich über den
 *      injizierten {@link ProcessScanner} (feste Binaries, feste Argumente, keine
 *      Shell, keine Renderer-Werte — siehe `process-scan.ts`). Fehler → leer.
 *
 *  (2) PROJEKT-AUFZEICHNUNG (Schreiben in `<projekt>/.claude/settings.json`): Der
 *      vom Renderer gelieferte `projectPath` MUSS in der HIER berechneten
 *      Allowlist bekannter Projekte liegen (Vereinigung aus laufenden Sessions +
 *      den `cwd`-Werten der Audit-Manifeste). Ein nicht-allowlisteter Pfad wird
 *      fail-closed abgelehnt ({@link ProjectNotAllowedError}) — KEIN Schreiben,
 *      KEIN `~/..`-Ausbruch. Das Hook-KOMMANDO wird fest im Main berechnet
 *      (`buildHookCommand`, node-Interpreter) — NIE vom Renderer. Es werden die
 *      bestehenden Installer wiederverwendet (Merge/Backup/idempotent/
 *      rückstandsfrei), NUR im Projekt-Scope.
 *
 *  (3) LOG-ORDNER ÖFFNEN: NUR ein Pfad INNERHALB der Audit-Wurzel, aus einer
 *      gültigen Session-Referenz contained abgeleitet (`resolveContainedSessionDir`
 *      + `assertInsideRoot`). Der `shell.openPath`-Aufruf ist injiziert; bei jedem
 *      Fehler → harmloses `{ opened: false }` (der Ordnerpfad wird NIE an den
 *      Renderer zurückgegeben).
 */

import path from 'node:path';

import { listSessions, uninstallHooks } from '@auditwall/audit-store';
import { installClaudeHooks, resolveClaudeSettingsPath } from '@auditwall/claude-adapter';

import type {
  AppSettings,
  OpenLogFolderResult,
  OpenSessionLogFolderInput,
  RecordableProject,
  RunningAgentSession,
  SetProjectRecordingInput,
} from '../shared/types.js';
import { loadAppSettings, setAutoOpenLogFolder as persistAutoOpen } from './app-settings.js';
import { buildHookCommand, type HookGrundlage } from './hook-command.js';
import { hookEintrag } from './hook-status.js';
import { assertInsideRoot, resolveContainedSessionDir } from './path-guard.js';
import { scanRunningClaudeSessions, type ProcessScanner } from './process-scan.js';

/**
 * Im Main-Prozess fixierter Kontext der Agent-IPC. Alle sicherheitsrelevanten
 * Werte werden vom Bootstrap (`main.ts`) gesetzt — NIE aus Renderer-Eingaben.
 */
export interface AgentContext extends HookGrundlage {
  /** Audit-Wurzelordner (resolveAuditRoot). */
  root: string;
  /** Injizierte OS-Prozess-Erkennung (real: spawnProcessScanner). */
  scanner: ProcessScanner;
  /**
   * Injizierter Ordner-Öffner (real: `shell.openPath`). Erhält AUSSCHLIESSLICH
   * einen bereits contained geprüften Pfad INNERHALB der Audit-Wurzel.
   */
  openPath: (dir: string) => void;
}

/** Fehler: der angeforderte Projektpfad ist nicht in der Allowlist (fail-closed). */
export class ProjectNotAllowedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProjectNotAllowedError';
  }
}

/**
 * Zustand der Aufzeichnung in `<projectPath>/.claude/settings.json`. Aufgezeichnet
 * wird nur, wenn es das eingetragene Programm und Skript noch gibt.
 */
function projektAufzeichnung(projectPath: string): { recording: boolean; broken: boolean } {
  const { installed, broken } = hookEintrag(
    resolveClaudeSettingsPath('project', { cwd: projectPath }),
  );
  return { recording: installed && !broken, broken };
}

/**
 * Best-effort erkannte, aktuell laufende Claude-Code-Sessions. Read-only; je
 * Session zusätzlich, ob das Projekt bereits auf Aufzeichnung steht. Ein
 * Scan-Fehler ist ein leeres Ergebnis (kein Wurf).
 */
export function listRunningAgentSessions(ctx: AgentContext): RunningAgentSession[] {
  return scanRunningClaudeSessions(ctx.scanner).map((s) => {
    const projectPath = path.resolve(s.projectPath);
    return {
      pid: s.pid,
      projectPath,
      projectName: path.basename(projectPath),
      recording: projektAufzeichnung(projectPath).recording,
    };
  });
}

/**
 * Bekannte Projekte = Vereinigung aus (a) laufenden Sessions und (b) den `cwd`-
 * Projektpfaden aller Audit-Manifeste. Diese Liste ist zugleich die ALLOWLIST
 * für {@link setProjectRecording}. Deterministisch sortiert.
 */
export function listRecordableProjects(ctx: AgentContext): RecordableProject[] {
  const laufend = new Set(
    scanRunningClaudeSessions(ctx.scanner).map((s) => path.resolve(s.projectPath)),
  );
  const alle = new Set<string>(laufend);
  for (const summary of listSessions(ctx.root)) {
    const cwd = summary.manifest?.session.cwd;
    if (typeof cwd === 'string' && cwd.trim() !== '') {
      alle.add(path.resolve(cwd));
    }
  }
  return [...alle]
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .map((projectPath) => ({
      projectPath,
      projectName: path.basename(projectPath),
      ...projektAufzeichnung(projectPath),
      running: laufend.has(projectPath),
    }));
}

/**
 * Schaltet die PROJEKT-Scope-Aufzeichnung für ein Projekt ein/aus. Der
 * `projectPath` MUSS (nach `path.resolve`) in der aktuell berechneten Allowlist
 * liegen — sonst {@link ProjectNotAllowedError} (fail-closed, KEIN Schreiben).
 * Ziel-Pfad UND Hook-Kommando kommen ausschließlich aus dem Main-Kontext.
 * Liefert die neue Projektliste.
 */
export function setProjectRecording(
  ctx: AgentContext,
  input: SetProjectRecordingInput,
): RecordableProject[] {
  const ziel = path.resolve(input.projectPath);

  // ALLOWLIST-Prüfung (Vertrauensgrenze 2): nur ein bekanntes Projekt ist
  // zulässig — ein beliebiger Renderer-Pfad bzw. ein `~/..`-Ausbruch matcht
  // keinen (aufgelösten) Allowlist-Eintrag und wird fail-closed abgewiesen.
  const allowlist = new Set(listRecordableProjects(ctx).map((p) => p.projectPath));
  if (!allowlist.has(ziel)) {
    throw new ProjectNotAllowedError(
      'Das Projekt ist nicht in der Liste bekannter Projekte, die Aufzeichnung wird ' +
        'nicht verändert.',
    );
  }

  const settingsPath = resolveClaudeSettingsPath('project', { cwd: ziel });
  if (input.enabled) {
    // buildHookCommand wirft, wenn der Hook nicht laufen könnte. Dann bleibt die
    // Datei unverändert.
    installClaudeHooks({
      settingsPath,
      command: buildHookCommand(ctx, false),
    });
  } else {
    uninstallHooks({ settingsPath });
  }
  return listRecordableProjects(ctx);
}

/**
 * Öffnet den Log-Ordner einer Session — NUR INNERHALB der Audit-Wurzel. Die
 * Session-Referenz wird contained aufgelöst; JEDER Fehler (nicht auflösbar,
 * außerhalb, Öffnen scheitert) ergibt ein harmloses `{ opened: false }`. Der
 * Ordnerpfad wird NIE zurückgegeben (kein Pfad-Leak).
 */
export function openSessionLogFolder(
  ctx: AgentContext,
  input: OpenSessionLogFolderInput,
): OpenLogFolderResult {
  let dir: string;
  try {
    // Auflösung liefert bereits einen Realpfad INNERHALB der Wurzel …
    dir = resolveContainedSessionDir(input.sessionRef, ctx.root);
    // … defensiv erneut prüfen (Belt-and-suspenders).
    assertInsideRoot(dir, ctx.root);
  } catch {
    return { opened: false };
  }
  try {
    ctx.openPath(dir);
    return { opened: true };
  } catch {
    return { opened: false };
  }
}

/** Liest die App-Einstellungen (contained). */
export function getAppSettings(ctx: AgentContext): AppSettings {
  return loadAppSettings(ctx.root);
}

/** Setzt „Log-Ordner bei Sitzungsende automatisch öffnen" (contained). */
export function setAutoOpenLogFolder(ctx: AgentContext, enabled: boolean): AppSettings {
  return persistAutoOpen(ctx.root, enabled);
}
