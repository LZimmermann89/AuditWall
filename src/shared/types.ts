/**
 * Gemeinsame IPC-Datentypen (Single Source of Truth) für Preload, Main und
 * Renderer der AuditWall-Desktop-App.
 *
 * Diese Datei enthält nur reine TypeScript-Typen und keinerlei
 * Laufzeitcode oder Node-/Electron-Import. Dadurch kann sie sowohl im
 * Renderer (Browser, kein Node) als auch im Main-Prozess (Node) genutzt
 * werden. Die Renderer-Seite erhält NIE direkten Datei-/Node-Zugriff — sie
 * kennt nur diese über IPC übertragenen, redigierten Datentypen.
 *
 * Alle Werte, die über die IPC-Grenze wandern, sind bereits redigiert
 * (Redaction-by-default): Der Main-Prozess reicht ausschließlich
 * die von `@auditwall/audit-store` gelesenen, bereits redigierten Felder durch.
 */

/** Risikostufe eines Events (Spiegel von RISK_LEVELS aus @auditwall/audit-store). */
export type RiskLevel = 'none' | 'low' | 'medium' | 'high' | 'critical';

/** Redaktionsmodus (1 = Minimal, 2 = Standard, 3 = Vollbeleg). */
export type RedactionMode = 1 | 2 | 3;

/** Harmloser, typisierter Fehler an den Renderer — nie ein Stacktrace/Pfad-Leak. */
export interface IpcError {
  /** Maschinenlesbarer Fehlercode (z. B. 'validation', 'not_found', 'contained'). */
  code: string;
  /** Deutsche, für Endnutzer verständliche Meldung ohne interne Pfade. */
  message: string;
}

/** Ergebnis-Umschlag jedes IPC-Aufrufs: entweder Daten oder ein harmloser Fehler. */
export type IpcResult<T> = { ok: true; data: T } | { ok: false; error: IpcError };

/** Kurzinfo einer Session für die Session-Liste. */
export interface SessionListItem {
  /** Eindeutiger Bezeichner der Akte (Pfad im Audit-Ordner), Eingang für Detailaufrufe. */
  ref: string;
  sessionId: string;
  workspace: string;
  /** Datumsordner (YYYY-MM-DD). */
  date: string;
  folderName: string;
  agentName: string;
  agentModel: string;
  eventCount: number;
  /** Hash-Kette nachgerechnet: gültig? */
  chainValid: boolean;
  /** Session abgeschlossen (finalized_at gesetzt)? */
  finalized: boolean;
  startedAt: string;
  /** Höchste in der Session beobachtete Risikostufe. */
  maxRiskLevel: RiskLevel;
  /** Manifest lesbar und valide? */
  manifestOk: boolean;
  /** Ordnername der abgeschlossenen Akte derselben Sitzung, an die diese anschließt. */
  setztFort: string | null;
}

/**
 * Live-Schnappschuss aller Sessions für den Push-Kanal (`auditwall:sessions:push`).
 *
 * Enthält AUSSCHLIESSLICH bereits redigierte, serialisierbare {@link SessionListItem}-
 * Werte (keine absoluten Pfade, keine Rohdaten). `revision` ist ein monoton
 * steigender Zähler des Main-Prozesses (kein Wanduhr-Zeitstempel) — der Renderer
 * kann damit veraltete Nachrichten erkennen; die getestete Nutzlast bleibt
 * deterministisch (kein Date.now() in getesteten Ausgaben).
 */
export interface SessionsSnapshot {
  revision: number;
  sessions: SessionListItem[];
}

/** Detailinformationen einer Session (Kopfdaten, ohne Events). */
export interface SessionDetail {
  ref: string;
  sessionId: string;
  workspace: string;
  date: string;
  folderName: string;
  agentName: string;
  agentVersion: string;
  agentModel: string;
  cwd: string;
  startedAt: string;
  endedAt: string | null;
  finalized: boolean;
  toolVersion: string;
  redactionMode: RedactionMode;
  machineName: string;
  repoHash: string | null;
  hookConfigHash: string | null;
  buildHash: string | null;
  sbomHash: string | null;
  chainValid: boolean;
  eventCount: number;
  networkSelftest: { ranAt: string; outcome: SelftestOutcome; details: string | null } | null;
}

/** Was sich während einer Aktion an Dateien geändert hat. */
export interface FileChanges {
  /** Verglichen mit dem Stand direkt vor der Aktion? Sonst mit dem letzten Commit. */
  seitVorDerAktion: boolean;
  /** Die genannten Dateien; im Minimalmodus leer. */
  files: { path: string; change: 'created' | 'modified' | 'deleted'; changedBefore: boolean }[];
  /** Zahl aller betroffenen Dateien. */
  total: number;
}

/** Ein einzelnes Event (bereits redigiert) für Timeline und Event-Detail. */
export interface EventItem {
  eventId: string;
  eventType: string;
  observedAt: string;
  riskLevel: RiskLevel;
  riskScore: number;
  riskSignals: string[];
  summary: string;
  /** Belegter Ausgang der zugehörigen Aktion; null, wenn das Ereignis zu keiner gehört. */
  actionOutcome: string | null;
  /** Kam die zugehörige Aktion nachweislich nicht zur Ausführung? */
  actionPrevented: boolean;
  /** Worauf die Erklärung beruht (keine „Gedanken der KI"). */
  basis: string[];
  toolName: string | null;
  /** Redigierte Tool-Eingabe als hübsch formatiertes JSON (oder null). */
  toolInput: string | null;
  /** Redigierte Tool-Antwort als hübsch formatiertes JSON (oder null). */
  toolOutput: string | null;
  /**
   * Vom Agenten AUSGEGEBENES Reasoning (redigiert) — nur bei
   * `assistant.reasoning`, sonst null. EHRLICH: Modell-Ausgabe, KEIN interner
   * Gedanke des Modells.
   */
  reasoning: string | null;
  /** Ereignis-Hash aus der Kette (Integritätsanker) — oder null, wenn nicht vorhanden. */
  eventHash: string | null;
  /**
   * Dateiname des zugehörigen Arbeitsbaum-Diffs (nur der Basisname innerhalb
   * `evidence/diffs/`, kein Pfad) — oder null, wenn dieses Ereignis keinen Diff hat.
   */
  diffRef: string | null;
  /** Was sich während der Aktion an Dateien geändert hat; null ohne diese Angabe. */
  fileChanges: FileChanges | null;
  /** Vollständiges, redigiertes Event als hübsch formatiertes JSON. */
  json: string;
}

/** Ergebnis der Integritätsprüfung einer Session. */
export interface VerifyResult {
  valid: boolean;
  eventCount: number;
  brokenAtIndex: number | null;
  brokenEventId: string | null;
  reason: string | null;
  /** Wurden Manifest-Datei-Hashes geprüft (nur bei finalisierten Sessions)? */
  manifestChecked: boolean;
  manifestValid: boolean;
  manifestMismatches: string[];
}

/** Ein Workspace mit Sessionzahl. */
export interface WorkspaceItem {
  name: string;
  sessionCount: number;
}

/** Status eines Agent-Adapters für die Beleg-Ansicht. */
export interface AdapterStatus {
  name: string;
  status: string;
  /**
   * Erfassungsgrad-Hinweis des Adapters: welche
   * Ereignisse belegbar erfasst werden und welche nicht (z. B. „Einige
   * Codex-interne Tool-Pfade sind derzeit nicht vollständig interceptbar").
   */
  erfassungsgrad: string;
}

/** Hook-Installationsstatus (pro Scope) für die Beleg-Ansicht. */
export interface HookStatus {
  scope: string;
  installiert: boolean;
  ereignisse: number;
  hookConfigHash: string | null;
  pfad: string;
}

/**
 * Beleg-Ansicht — die wichtigste Vertrauensseite. Enthält alle
 * dort geforderten Felder. Felder, die erst später befüllt werden (Build-Hash,
 * SBOM-Hash ), sind als `null` vorhanden (Feld-vor-Befüllung-Muster).
 */
export interface BelegInfo {
  produktVersion: string;
  buildHash: string | null;
  sbomHash: string | null;
  installationspfad: string;
  auditDatenpfad: string;
  aktiveAdapter: AdapterStatus[];
  hooks: HookStatus[];
  /** Immer false — AuditWall öffnet keinen Port. */
  portOffen: boolean;
  portHinweis: string;
  /** Immer false — es wurden keine Netzwerkzugriffe von AuditWall beobachtet. */
  netzwerkzugriffeBeobachtet: boolean;
  netzwerkHinweis: string;
  letzterSelbsttest: { ranAt: string; outcome: SelftestOutcome } | null;
  redaktionsmodus: RedactionMode;
  redaktionsmodusLabel: string;
  hashKette: { sessions: number; gueltig: number; ungueltig: number };
  signaturstatus: string;
  fingerprint: string | null;
  exportStatus: { packs: number };
  /** Hinweis (wortgetreu). */
  agentCloudHinweis: string;
  /** Free-Forever-Hinweis (wortgetreu). */
  freeForeverHinweis: string;
}

/** Erlaubte Policy-Aktionen (Spiegel von POLICY_ACTIONS aus @auditwall/policy-engine). */
export type PolicyActionValue = 'block' | 'ask' | 'flag';

/** Eine einzelne Policy-Regel für den Policy-Editor (Ansicht). */
export interface PolicyRuleView {
  id: string;
  kategorie: string;
  /** Wirksame Aktion (nach Anwendung der policy.json-Überschreibungen). */
  aktion: string;
  beschreibung: string;
  /** true = eingebaute Standardregel, false = benutzerdefinierte Regel aus policy.json. */
  standard: boolean;
  /** Standard-Aktion der eingebauten Regel (null bei benutzerdefinierten Regeln). */
  standardAktion: string | null;
  /** Ist die Regel aktuell aktiv? (Standardregeln können deaktiviert sein.) */
  enabled: boolean;
}

/** Aufgelöste Policy (Standardregeln + policy.json) für den Policy-Editor. */
export interface PolicyView {
  rules: PolicyRuleView[];
  warnings: string[];
  policyPfad: string;
  /** Relativer, redigierter Ablageort der policy.json (kein absoluter Pfad-Leak). */
  policyOrt: string;
}

/** Ein Regel-Eintrag, wie ihn der Renderer für policy.json vorschlägt (Save-Eingabe). */
export interface PolicyRuleEntryInput {
  id: string;
  enabled?: boolean;
  aktion?: PolicyActionValue;
}

/** Gewünschter policy.json-Inhalt, den der Renderer beim Speichern übergibt. */
export interface PolicyConfigInput {
  schema_version?: string;
  hinweis?: string;
  rules?: PolicyRuleEntryInput[];
}

/** Ergebnis eines Policy-Speichervorgangs (inkl. erzeugtem Audit-Ereignis). */
export interface PolicySaveResult {
  /** Neu aufgelöste Policy nach dem Speichern. */
  policy: PolicyView;
  /** Kurzbeschreibung des angehängten Audit-Ereignisses. */
  auditEreignis: { observedAt: string; summary: string; entryHash: string };
  /** Menschenlesbare Liste der vorgenommenen Änderungen. */
  aenderungen: string[];
}

/** Ein einzelner Diff-Eintrag einer Session (Datei in evidence/diffs/). */
export interface DiffFileItem {
  /** Basisname der Diff-Datei (z. B. „<eventId>.diff"). */
  id: string;
  /** Größe in Bytes (zur Anzeige). */
  sizeBytes: number;
}

/** Liste der verfügbaren Diffs einer Session. */
export interface DiffIndex {
  ref: string;
  diffs: DiffFileItem[];
}

/** Inhalt eines einzelnen, contained gelesenen Diffs (roher, unescapeter Text). */
export interface DiffContent {
  id: string;
  /** Roher Diff-Text (der Renderer parst und escaped ihn sicher). */
  text: string;
  /** true, wenn der Inhalt wegen Übergröße gekürzt wurde. */
  gekuerzt: boolean;
}

/** Ausgang des Netzwerk-Selbsttests; unvollständig, wenn eine Prüfung nicht laufen konnte. */
export type SelftestOutcome = 'bestanden' | 'fehlgeschlagen' | 'unvollstaendig';

/** Eine Prüfung des ausgeführten Netzwerk-Selbsttests. */
export interface SelftestRunCheck {
  id: string;
  titel: string;
  /** bestanden | fehlgeschlagen | uebersprungen | hinweis */
  status: string;
  details: string[];
}

/** Ergebnis des über IPC ausgelösten Netzwerk-Selbsttests. */
export interface SelftestRunResult {
  outcome: SelftestOutcome;
  ranAt: string;
  checks: SelftestRunCheck[];
}

/** Art eines Exports (Export-Center). */
export type ExportKind = 'audit-pack' | 'management-report' | 'readiness';

/** Eine erzeugte Export-Datei (relativer, redigierter Ablageort). */
export interface ExportArtifact {
  name: string;
  /** Pfad relativ zur Audit-Wurzel (POSIX, kein absoluter Pfad-Leak). */
  relPath: string;
}

/**
 * Export-Anfrage des Renderers (diskriminiert über `kind`). Der Rohdaten-Export
 * (`audit-pack` mit `includeRaw`) verlangt `confirmRaw` — sonst fail-closed.
 */
export type ExportRequest =
  | { kind: 'audit-pack'; ref: string; includeRaw: boolean; confirmRaw: boolean }
  | { kind: 'management-report'; ref: string }
  | { kind: 'readiness'; workspace: string | null };

/** Ergebnis eines Exports (Ablageort relativ/benannt, Fingerprint, Rohdaten-Status). */
export interface ExportResult {
  kind: ExportKind;
  /** Wurde der (verschlüsselte) Rohdaten-Tresor mitgenommen? */
  rawIncluded: boolean;
  /** Signatur-Fingerprint (nur beim Audit-Pack), sonst null. */
  fingerprint: string | null;
  /** Ablageort relativ zur Audit-Wurzel (kein absoluter Pfad). */
  location: string;
  artifacts: ExportArtifact[];
  hinweis: string;
}

/** Audit-Readiness-Report für die UI. */
export interface ReadinessView {
  markdown: string;
  html: string;
  workspace: string | null;
  sessionCount: number;
}

/** Eine Prüfung des Netzwerk-Selbsttests (Anzeige/Anleitung). */
export interface SelftestCheckView {
  titel: string;
  status: string;
  details: string[];
}

/** Informationen für die Netzwerk-Selbsttest-Ansicht (Platzhalter in Stufe 1). */
export interface SelftestInfo {
  hinweis: string;
  portOffen: boolean;
  checks: SelftestCheckView[];
}

// ---------------------------------------------------------------------------
// Setup-Wizard (privilegierte Setup-IPC).
//
// Diese Typen tragen NUR bereits redigierte, serialisierbare Werte über die
// IPC-Grenze. Insbesondere `SetupStatus.auditRoot` ist NUR der kurze
// Basisname des Audit-Ordners — NIE der absolute Pfad (kein Pfad-Leak).
// ---------------------------------------------------------------------------

/** Ein Agent-Adapter, den der Wizard ein-/ausschalten darf. */
export type SetupAdapter = 'claude' | 'codex';

/** Der Installations-Scope (User-weit oder projektlokal). */
export type SetupScope = 'user' | 'project';

/** Installationsstatus eines Adapters je Scope (rein bool, kein Pfad-Leak). */
export interface AdapterInstallStatus {
  /** auditwall-Hook im User-Scope installiert? */
  installedUser: boolean;
  /** auditwall-Hook im Projekt-Scope installiert? */
  installedProject: boolean;
  /** Startet der Hook im User-Scope ein Programm oder Skript, das es nicht mehr gibt? */
  brokenUser: boolean;
  /** Ebenso für den Hook im Projekt-Scope. */
  brokenProject: boolean;
}

/**
 * Setup-Status (Wizard). Enthält ausschließlich redigierte, kurze Werte —
 * `auditRoot` ist NUR der Basisname des Audit-Ordners (kein absoluter Pfad).
 */
export interface SetupStatus {
  /** Kurzname (Basisname) des Audit-Ordners — KEIN absoluter Pfad. */
  auditRoot: string;
  /** Ed25519-Schlüsselpaar (public + private) lokal vorhanden? */
  keysPresent: boolean;
  claude: AdapterInstallStatus;
  codex: AdapterInstallStatus;
  /** Node, mit dem der Hook läuft (Home-Verzeichnis als `~`), sonst null. */
  hookNode: string | null;
  /** Warum sich gerade kein Hook einrichten lässt, samt Ausweg; sonst null. */
  hookHindernis: string | null;
  /** Letzter in einem Manifest verankerter Netzwerk-Selbsttest (oder null). */
  lastSelftest: { ranAt: string; outcome: SelftestOutcome } | null;
  /** Aktiver Redaktionsmodus aus der Konfiguration (Default 2). */
  redactionMode: RedactionMode;
}

/**
 * Eingabe für {@link SetupStatus}-verändernde Adapter-Aktion. Der Renderer
 * liefert AUSSCHLIESSLICH diese drei Felder — KEINEN Pfad, KEIN Kommando. Der
 * Ziel-Pfad und das einzutragende Hook-Kommando werden ausschließlich im
 * Main-Prozess fest berechnet.
 */
export interface SetAdapterEnabledInput {
  adapter: SetupAdapter;
  scope: SetupScope;
  enabled: boolean;
}

/** Ergebnis des über den Wizard ausgelösten Netzwerk-Selbsttests (verdichtet). */
export interface SetupSelftestResult {
  outcome: SelftestOutcome;
  /** Zeitpunkt des Laufs (ISO-UTC). */
  ranAt: string;
  /** Verdichtete, menschenlesbare Zusammenfassung der Prüfungen. */
  details: string;
}

/** Eingabe für {@link SetRedactionResult}: gewünschter Redaktionsmodus. */
export interface SetRedactionInput {
  mode: RedactionMode;
}

/**
 * Ergebnis des Setzens des Redaktionsmodus. Modus 3 (Vollbeleg) verlangt eine
 * lokale Passphrase/Vault-Vorbereitung und wird nicht über den Wizard
 * aktiviert — dann bleibt `applied` false, `requiresOutOfBand` true und der
 * bisherige (Default-)Modus wirksam.
 */
export interface SetRedactionResult {
  /** Wurde der Modus tatsächlich in die Konfiguration geschrieben? */
  applied: boolean;
  /** true bei Modus 3 — außerhalb des Wizards einzurichten. */
  requiresOutOfBand: boolean;
  /** Der nach der Aktion wirksame Modus. */
  effectiveMode: RedactionMode;
  /** Menschenlesbarer Hinweis (deutsch, ohne internen Pfad). */
  hinweis: string;
  /** Neuer Gesamt-Setup-Status nach der Aktion. */
  status: SetupStatus;
}

// ---------------------------------------------------------------------------
// OS-Prozess-Erkennung + Projekt-Aufzeichnung + Log-Ordner (privilegierte
// Agent-IPC). Neue Vertrauensgrenzen — siehe agent-service.ts.
//
// GRENZE (best-effort-Heuristik): Die Prozess-Erkennung kann laufende
// Claude-Code-Sessions verpassen ODER Fremdprozesse fälschlich anzeigen. Das
// `projectPath`-Feld ist hier enthalten — die zu erfassenden Projekte
// SIND die eigenen Arbeitsverzeichnisse des Nutzers und werden vom Renderer für
// den Rückruf `setProjectRecording` benötigt (die Allowlist im Main ist die
// Sicherheitskontrolle). NIE geleakt werden dagegen der Audit-Wurzelpfad,
// Session-Ordnerpfade oder Stacktraces.
// ---------------------------------------------------------------------------

/**
 * Eine best-effort erkannte, aktuell laufende Claude-Code-Session (aus der
 * OS-Prozessliste + deren Arbeitsverzeichnis via lsof).
 */
export interface RunningAgentSession {
  /** Betriebssystem-Prozess-ID der erkannten Session. */
  pid: number;
  /** Arbeitsverzeichnis (Projekt) der Session — Identität für die Aufzeichnung. */
  projectPath: string;
  /** Anzeigename des Projekts (Basisname des Arbeitsverzeichnisses). */
  projectName: string;
  /** Steht dieses Projekt bereits auf Aufzeichnung (Projekt-Scope-Hook installiert)? */
  recording: boolean;
}

/**
 * Ein bekanntes Projekt (Vereinigung aus laufenden Sessions + Workspaces aus den
 * Audit-Daten). Diese Liste ist zugleich die ALLOWLIST für
 * {@link SetProjectRecordingInput}.
 */
export interface RecordableProject {
  /** Absoluter Projektpfad (Identität für den Aufzeichnungs-Rückruf/Allowlist). */
  projectPath: string;
  /** Anzeigename (Basisname des Projektpfads). */
  projectName: string;
  /** Projekt-Scope-Aufzeichnungs-Hook installiert und startbar? */
  recording: boolean;
  /** Hook eingetragen, aber sein Programm oder Skript gibt es nicht mehr? */
  broken: boolean;
  /** Läuft aktuell (best-effort) eine Session in diesem Projekt? */
  running: boolean;
}

/**
 * Live-Schnappschuss der laufenden Sessions für den Push-Kanal
 * (`auditwall:agent:running:push`). `revision` ist ein monoton steigender
 * Zähler des Main-Prozesses (kein Wanduhr-Zeitstempel).
 */
export interface RunningSessionsSnapshot {
  revision: number;
  sessions: RunningAgentSession[];
}

/** Eingabe für {@link RecordableProject}-verändernde Aufzeichnungs-Aktion. */
export interface SetProjectRecordingInput {
  /**
   * Projektpfad — MUSS in der aktuell im Main berechneten Allowlist bekannter
   * Projekte enthalten sein (sonst fail-closed, kein Schreiben). Das
   * Hook-Kommando und der Ziel-Pfad `<projectPath>/.claude/settings.json` werden
   * ausschließlich im Main berechnet.
   */
  projectPath: string;
  /** true = Projekt-Scope-Hook installieren, false = rückstandsfrei entfernen. */
  enabled: boolean;
}

/** Eingabe für {@link OpenLogFolderResult}: welche Session soll geöffnet werden. */
export interface OpenSessionLogFolderInput {
  /** Session-Referenz (Session-ID oder Ordnername) — wird contained aufgelöst. */
  sessionRef: string;
}

/** Ergebnis von {@link OpenSessionLogFolderInput}: harmlos, ohne Pfad-Leak. */
export interface OpenLogFolderResult {
  /** true, wenn der Ordner (innerhalb der Audit-Wurzel) geöffnet wurde. */
  opened: boolean;
}

/** App-Einstellungen (contained in `<root>/.auditwall/app-settings.json`). */
export interface AppSettings {
  /** Log-Ordner bei Sitzungsende automatisch öffnen? (Default: true.) */
  autoOpenLogFolderOnFinalize: boolean;
}

/** Eingabe zum Setzen der Auto-Öffnen-Einstellung. */
export interface SetAutoOpenLogFolderInput {
  enabled: boolean;
}
