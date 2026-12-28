/**
 * IPC-Kanalnamen und die typisierte, im Preload freigegebene API.
 *
 * Reine Konstanten und Typen (kein Node-/Electron-Import), damit sowohl
 * Preload als auch Renderer diese Datei nutzen können. Die Kanalnamen sind die
 * EINZIGE Vertrauensschnittstelle zwischen Renderer und Main — jeder Kanal hat
 * im Main-Prozess einen Zod-validierten, pfad-contained Handler.
 */

import type {
  AppSettings,
  BelegInfo,
  DiffContent,
  DiffIndex,
  EventItem,
  ExportRequest,
  ExportResult,
  IpcResult,
  OpenLogFolderResult,
  PolicyConfigInput,
  PolicySaveResult,
  PolicyView,
  ReadinessView,
  RecordableProject,
  RunningAgentSession,
  RunningSessionsSnapshot,
  SelftestInfo,
  SelftestRunResult,
  SessionDetail,
  SessionListItem,
  SessionsSnapshot,
  SetAdapterEnabledInput,
  SetProjectRecordingInput,
  SetRedactionInput,
  SetRedactionResult,
  SetupSelftestResult,
  SetupStatus,
  VerifyResult,
  WorkspaceItem,
} from './types.js';

/** Name, unter dem die typisierte API im Renderer erreichbar ist (`window.auditwall`). */
export const BRIDGE_KEY = 'auditwall';

/** Alle IPC-Kanalnamen (mit Präfix, kollisionsarm). */
export const IPC = {
  listSessions: 'auditwall:sessions:list',
  getSession: 'auditwall:sessions:get',
  getEvents: 'auditwall:events:get',
  verifySession: 'auditwall:session:verify',
  getBelegInfo: 'auditwall:beleg:get',
  getWorkspaces: 'auditwall:workspaces:get',
  getPolicy: 'auditwall:policy:get',
  getReadiness: 'auditwall:readiness:get',
  getSelftestInfo: 'auditwall:selftest:info',
  getDiffIndex: 'auditwall:diff:index',
  getDiff: 'auditwall:diff:get',
  runSelftest: 'auditwall:selftest:run',
  savePolicy: 'auditwall:policy:save',
  runExport: 'auditwall:export:run',
} as const;

/** Ein gültiger IPC-Kanalname (Request/Response über `ipcRenderer.invoke`). */
export type IpcChannel = (typeof IPC)[keyof typeof IPC];

/**
 * PRIVILEGIERTE Setup-Kanäle — getrennt von den reinen
 * Lese-Kanälen in {@link IPC}. Nur über diese vier Kanäle darf die App aus dem
 * Audit-Root-Containment ausbrechen und in `~/.claude/settings.json` bzw.
 * `.codex/hooks.json` schreiben. Die Vertrauensregeln (nur `adapter`/`scope`/
 * `enabled`/`mode` vom Renderer; Ziel-Pfad + Hook-Kommando ausschließlich im
 * Main berechnet) setzt der Setup-Dispatcher (`setup-dispatch.ts`) fail-closed
 * durch — mit eigenem Zod-Schema-Register (`SETUP_REQUEST_SCHEMAS`).
 */
export const SETUP_IPC = {
  getSetupStatus: 'auditwall:setup:status',
  setAdapterEnabled: 'auditwall:setup:adapter',
  runSelftest: 'auditwall:setup:selftest',
  setRedactionMode: 'auditwall:setup:redaction',
} as const;

/** Ein gültiger Setup-IPC-Kanalname. */
export type SetupIpcChannel = (typeof SETUP_IPC)[keyof typeof SETUP_IPC];

/**
 * PRIVILEGIERTE Agent-Kanäle (OS-Prozess-Erkennung + Projekt-Aufzeichnung +
 * Log-Ordner) — getrennt registriert (wie {@link SETUP_IPC}). Drei neue
 * Vertrauensgrenzen (siehe agent-service.ts):
 *   - `running`/`projects`: read-only best-effort-Prozess-Erkennung,
 *   - `record`: schreibt `<projekt>/.claude/settings.json` NUR für ein Projekt
 *     aus der im Main berechneten Allowlist (kein beliebiger Renderer-Pfad),
 *   - `openLog`: öffnet einen Ordner NUR INNERHALB der Audit-Wurzel.
 * Die Vertrauensregeln setzt der Agent-Dispatcher (`agent-dispatch.ts`)
 * fail-closed durch — mit eigenem Zod-Schema-Register (`AGENT_REQUEST_SCHEMAS`).
 */
export const AGENT_IPC = {
  getRunningAgentSessions: 'auditwall:agent:running',
  getRecordableProjects: 'auditwall:agent:projects',
  setProjectRecording: 'auditwall:agent:record',
  openSessionLogFolder: 'auditwall:agent:openlog',
  getAppSettings: 'auditwall:agent:settings:get',
  setAutoOpenLogFolder: 'auditwall:agent:settings:autoopen',
} as const;

/** Ein gültiger Agent-IPC-Kanalname. */
export type AgentIpcChannel = (typeof AGENT_IPC)[keyof typeof AGENT_IPC];

/**
 * Live-Kanäle der Agent-Erkennung (getrennt von {@link LIVE}).
 *
 * - `subscribeRunning` / `unsubscribeRunning`: renderer→main-Signale
 *   (`ipcRenderer.send`) OHNE Nutzlast — Interesse an Live-Aktualisierung der
 *   laufenden Sessions an-/abmelden.
 * - `pushRunning`: main→renderer-Push (`webContents.send`) einer
 *   {@link RunningSessionsSnapshot} (periodischer Poller im Main).
 * - `sessionFinalized`: main→renderer-Ereignis, wenn eine aufgezeichnete Session
 *   finalisiert wurde (trägt NUR die serialisierbare Session-Referenz).
 */
export const AGENT_LIVE = {
  subscribeRunning: 'auditwall:agent:running:subscribe',
  unsubscribeRunning: 'auditwall:agent:running:unsubscribe',
  pushRunning: 'auditwall:agent:running:push',
  sessionFinalized: 'auditwall:agent:finalized',
} as const;

/** Ein gültiger Agent-Live-Kanalname. */
export type AgentLiveChannel = (typeof AGENT_LIVE)[keyof typeof AGENT_LIVE];

/**
 * Live-Kanäle (getrennt von den Request/Response-Kanälen in {@link IPC}).
 *
 * - `subscribeSessions` / `unsubscribeSessions`: renderer→main-Signale
 *   (`ipcRenderer.send`) OHNE Nutzlast — sie melden nur an- bzw. abgemeldetes
 *   Interesse an Live-Aktualisierungen. Der Main-Prozess ignoriert jede Nutzlast.
 * - `pushSessions`: der EINZIGE main→renderer-Push-Kanal (`webContents.send`).
 *   Er trägt ausschließlich bereits redigierte, serialisierbare Session-Metadaten
 *   ({@link SessionsSnapshot}) — NIE absolute Pfade, Rohdaten oder Stacktraces.
 */
export const LIVE = {
  subscribeSessions: 'auditwall:sessions:subscribe',
  unsubscribeSessions: 'auditwall:sessions:unsubscribe',
  pushSessions: 'auditwall:sessions:push',
} as const;

/** Ein gültiger Live-Kanalname. */
export type LiveChannel = (typeof LIVE)[keyof typeof LIVE];

/**
 * Die minimale, asynchrone API, die der Preload via contextBridge freigibt.
 * Jede Methode ruft NUR `ipcRenderer.invoke(<kanal>, args)` auf — der Renderer
 * erhält keinerlei sonstigen Node-/Prozess-Zugriff.
 */
export interface AuditWallApi {
  listSessions(workspace: string | null): Promise<IpcResult<SessionListItem[]>>;
  getSession(ref: string): Promise<IpcResult<SessionDetail>>;
  getEvents(ref: string): Promise<IpcResult<EventItem[]>>;
  verifySession(ref: string): Promise<IpcResult<VerifyResult>>;
  getBelegInfo(): Promise<IpcResult<BelegInfo>>;
  getWorkspaces(): Promise<IpcResult<WorkspaceItem[]>>;
  getPolicy(): Promise<IpcResult<PolicyView>>;
  getReadiness(workspace: string | null): Promise<IpcResult<ReadinessView>>;
  getSelftestInfo(): Promise<IpcResult<SelftestInfo>>;
  /** Verfügbare Datei-Diffs einer Session (aus evidence/diffs/, contained). */
  getDiffIndex(ref: string): Promise<IpcResult<DiffIndex>>;
  /** Roher Diff-Text einer contained gelesenen Diff-Datei (Renderer escaped ihn). */
  getDiff(ref: string, diffId: string): Promise<IpcResult<DiffContent>>;
  /** Löst den lokalen Netzwerk-Selbsttest aus (läuft vollständig offline). */
  runSelftest(): Promise<IpcResult<SelftestRunResult>>;
  /**
   * Schreibt einen neuen policy.json-Inhalt (contained) und hängt ein
   * Audit-Ereignis an. Fail-closed: ungültige Eingabe wird abgelehnt (Zod).
   */
  savePolicy(config: PolicyConfigInput): Promise<IpcResult<PolicySaveResult>>;
  /**
   * Löst einen Export aus (Audit-Pack, Management-Report oder Readiness). Der
   * Rohdaten-Export (Audit-Pack, includeRaw) verlangt eine ausdrückliche
   * Bestätigung (confirmRaw) — sonst fail-closed.
   */
  runExport(request: ExportRequest): Promise<IpcResult<ExportResult>>;
  /**
   * Abonniert den Live-Push-Kanal für Session-Metadaten. `handler` wird mit
   * einem initialen Schnappschuss und danach bei jeder relevanten Änderung im
   * Audit-Ordner erneut aufgerufen (entprellt im Main-Prozess). Der Rückgabewert
   * meldet das Abonnement ab und räumt den Listener auf (kein Leak).
   */
  subscribeSessions(handler: (snapshot: SessionsSnapshot) => void): () => void;

  // --- Setup-Wizard (privilegierte Setup-IPC) ---------------

  /** Liest den Setup-Status (Adapter-Installation, Schlüssel, Redaktionsmodus, letzter Selbsttest). */
  getSetupStatus(): Promise<IpcResult<SetupStatus>>;
  /**
   * Schaltet einen Adapter in einem Scope ein/aus. Der Renderer liefert NUR
   * `{ adapter, scope, enabled }` — der Ziel-Pfad und das einzutragende
   * Hook-Kommando werden ausschließlich im Main-Prozess fest berechnet. Nutzt
   * die bestehenden Merge-/Backup-/idempotenten Installer.
   */
  setAdapterEnabled(input: SetAdapterEnabledInput): Promise<IpcResult<SetupStatus>>;
  /** Löst den Netzwerk-Selbsttest aus und liefert ein verdichtetes Ergebnis. */
  runSetupSelftest(): Promise<IpcResult<SetupSelftestResult>>;
  /**
   * Setzt den Redaktionsmodus (contained in `.auditwall/config.json`). Modus 3
   * wird nicht über den Wizard aktiviert (siehe {@link SetRedactionResult}).
   */
  setRedactionMode(input: SetRedactionInput): Promise<IpcResult<SetRedactionResult>>;

  // --- OS-Prozess-Erkennung + Projekt-Aufzeichnung + Log-Ordner ------------

  /** Best-effort erkannte, aktuell laufende Claude-Code-Sessions (read-only). */
  getRunningAgentSessions(): Promise<IpcResult<RunningAgentSession[]>>;
  /** Bekannte Projekte (laufende Sessions + Audit-Daten) — zugleich die Allowlist. */
  getRecordableProjects(): Promise<IpcResult<RecordableProject[]>>;
  /**
   * Schaltet die Projekt-Scope-Aufzeichnung für ein Projekt ein/aus. Der
   * `projectPath` MUSS in der im Main berechneten Allowlist liegen (sonst
   * fail-closed). Liefert die neue Projektliste.
   */
  setProjectRecording(input: SetProjectRecordingInput): Promise<IpcResult<RecordableProject[]>>;
  /**
   * Öffnet den Log-Ordner einer Session — NUR INNERHALB der Audit-Wurzel (aus
   * einer gültigen Session-Referenz contained abgeleitet). Fehler → harmlos.
   */
  openSessionLogFolder(sessionRef: string): Promise<IpcResult<OpenLogFolderResult>>;
  /** Liest die App-Einstellungen (contained in `.auditwall/app-settings.json`). */
  getAppSettings(): Promise<IpcResult<AppSettings>>;
  /** Setzt „Log-Ordner bei Sitzungsende automatisch öffnen". */
  setAutoOpenLogFolder(enabled: boolean): Promise<IpcResult<AppSettings>>;
  /**
   * Abonniert den Live-Push der laufenden Sessions (periodischer Poller im Main).
   * Rückgabewert meldet ab und räumt den Listener auf (kein Leak).
   */
  subscribeRunningSessions(handler: (snapshot: RunningSessionsSnapshot) => void): () => void;
  /**
   * Abonniert das Ereignis „aufgezeichnete Session finalisiert" (trägt nur die
   * Session-Referenz). Rückgabewert meldet ab.
   */
  onSessionFinalized(handler: (sessionRef: string) => void): () => void;
}
