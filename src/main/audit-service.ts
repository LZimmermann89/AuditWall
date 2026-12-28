/**
 * Kern der Datenzugriffe des Main-Prozesses — ohne Electron-Import,
 * damit die gesamte Logik unter vitest ohne ein Electron-Fenster testbar ist.
 *
 * Alle Daten werden über die bestehenden Bibliothekspakete gelesen
 * (@auditwall/audit-store, @auditwall/export-pack, @auditwall/policy-engine,
 * @auditwall/claude-adapter) — es wird KEINE Beweislogik dupliziert. Jede
 * Funktion arbeitet ausschließlich lesend innerhalb des Audit-Wurzelordners.
 */

import {
  existsSync,
  readFileSync,
  readdirSync,
  realpathSync,
  statSync,
  writeFileSync,
  type Dirent,
} from 'node:fs';
import path from 'node:path';

import {
  hookEntries,
  hooksInstalled,
  CLAUDE_AGENT_NAME,
  CODEX_AGENT_NAME,
  DEFAULT_REDACTION_MODE,
  SESSION_FILES,
  adapterCoverage,
  configDir,
  describeOutcome,
  isApprovalRequest,
  listSessions,
  loadConfig,
  loadPublicKey,
  loadSession,
  loadSessionManifest,
  ordnerAnlegen,
  publicKeyFingerprint,
  resolveSbomHash,
  selftestOutcome,
  summarizeActions,
  verifyChain,
  wasPrevented,
  writeDateiSicher,
  type ActionRecord,
  type AuditEvent,
  type SelftestOutcome,
} from '@auditwall/audit-store';
import {
  AUDIT_PACK_FILENAME,
  buildAuditPack,
  buildManagementReport,
  buildReadinessReport,
  verifyManifestFileHashes,
  type RawSessionFiles,
} from '@auditwall/export-pack';
import {
  STANDARD_RULES,
  loadPolicyConfig,
  policyConfigPath,
  resolvePolicy,
  type PolicyConfig,
} from '@auditwall/policy-engine';
import { computeHookConfigHash, resolveClaudeSettingsPath } from '@auditwall/claude-adapter';
import { resolveCodexHooksPath } from '@auditwall/codex-adapter';
import { runNetworkSelftest } from 'auditwall';

import type {
  BelegInfo,
  DiffContent,
  DiffIndex,
  EventItem,
  FileChanges,
  ExportRequest,
  ExportResult,
  HookStatus,
  PolicySaveResult,
  PolicyView,
  ReadinessView,
  RedactionMode,
  RiskLevel,
  SelftestInfo,
  SelftestRunResult,
  SessionDetail,
  SessionListItem,
  VerifyResult,
  WorkspaceItem,
} from '../shared/types.js';
import {
  PathContainmentError,
  assertInsideRoot,
  resolveContainedSessionDir,
} from './path-guard.js';
import { appendPolicyAuditEntry } from './policy-audit.js';

/** Rangfolge der Risikostufen (für die Höchstwert-Bestimmung). */
const RISK_RANK: Record<RiskLevel, number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const RISK_BY_RANK: RiskLevel[] = ['none', 'low', 'medium', 'high', 'critical'];

/** Beschriftung der Redaktionsmodi. */
const REDAKTIONSMODUS_LABEL: Record<number, string> = {
  1: '1: Minimal (nur Metadaten)',
  2: '2: Standard (Inhalte redigiert)',
  3: '3: Vollbeleg (Rohdaten lokal verschlüsselt)',
};

/** Optionen, die der Main-Prozess (mit Electron-Wissen) an die Beleg-Ansicht reicht. */
export interface BelegOptions {
  /** Produktversion (im Main aus app.getVersion()). */
  productVersion: string;
  /** Installationspfad der App (im Main aus app.getAppPath()). */
  installationsPfad: string;
  /** Home-Verzeichnis (für User-Scope-Hooks). */
  home: string;
  /** Projektverzeichnis (für Projekt-Scope-Hooks). */
  cwd: string;
  /** Eigener Ordner für Codex (`CODEX_HOME`), sonst gilt `<home>/.codex`. */
  codexHome?: string | undefined;
  /** Build-Hash — befüllt ab Release-Builds, sonst null. */
  buildHash: string | null;
  /**
   * Pfad zur mitgelieferten SBOM (`sbom.cdx.json`, neben dem gebündelten Main).
   * Aus ihr wird der SBOM-Hash berechnet; fehlt sie, bleibt das Feld
   * `null`.
   */
  sbomFile?: string | null;
}

function hoechsteRisikostufe(events: readonly AuditEvent[]): RiskLevel {
  let rang = 0;
  for (const event of events) {
    const r = RISK_RANK[event.risk.level] ?? 0;
    if (r > rang) {
      rang = r;
    }
  }
  return RISK_BY_RANK[rang] ?? 'none';
}

/** Lädt die Events einer Session robust (leeres Array bei Lesefehlern). */
function ladeEventsSicher(sessionDir: string): AuditEvent[] {
  try {
    return loadSession(sessionDir).events;
  } catch {
    return [];
  }
}

/**
 * Die teuren, pro Session aggregierten Werte (Hash-Ketten-Verifikation über die
 * volle Kette + Voll-Parse der Events für die Höchst-Risikostufe). Wird per
 * Session-Ordner über `size`+`mtime` von `events.jsonl`/`hash-chain.jsonl`
 * zwischengespeichert (siehe {@link sessionAggregat}).
 */
interface SessionAggregat {
  chainValid: boolean;
  eventCount: number;
  maxRiskLevel: RiskLevel;
  /** Ordnername der abgeschlossenen Akte, an die diese anschließt. */
  setztFort: string | null;
}

interface AggregatCacheEintrag extends SessionAggregat {
  eventsSize: number;
  eventsMtimeMs: number;
  chainSize: number;
  chainMtimeMs: number;
}

/**
 * Cache der teuren Aggregation je Session-Ordner. Ohne ihn würde JEDER Live-Tick
 * (entprellter fs.watch-Push, pro Abo) die GESAMTE Historie ALLER Sessions neu
 * re-hashen und neu parsen — O(gesamte Events) synchron auf dem Main-Prozess,
 * über die Lebensdauer einer wachsenden Session sogar O(n²). Der Cache rechnet
 * eine Session nur neu, wenn sich `size` oder `mtime` einer ihrer beiden
 * Ketten-Dateien geändert hat; finalisierte (unveränderte) Sessions bleiben
 * damit dauerhaft gecacht. Schlüssel ist der (real aufgelöste) Session-Ordner.
 */
const aggregatCache = new Map<string, AggregatCacheEintrag>();

/** Setzt den Aggregations-Cache zurück (nur für deterministische Tests). */
export function _leereAggregatCache(): void {
  aggregatCache.clear();
}

/** `size`/`mtimeMs` einer Datei oder `null`, wenn sie fehlt/unlesbar ist. */
function dateiKennung(pfad: string): { size: number; mtimeMs: number } | null {
  try {
    const s = statSync(pfad);
    return { size: s.size, mtimeMs: s.mtimeMs };
  } catch {
    return null;
  }
}

/**
 * Liefert die teure Aggregation einer Session aus dem Cache oder rechnet sie neu.
 * Neuberechnung nur bei geänderter Datei-Kennung (size+mtime) von
 * `events.jsonl`/`hash-chain.jsonl` — so entfällt der Voll-Reparse unveränderter
 * (insbesondere finalisierter) Sessions bei jedem Live-Tick.
 */
function sessionAggregat(sessionDir: string): SessionAggregat {
  const events = dateiKennung(path.join(sessionDir, SESSION_FILES.events));
  const chain = dateiKennung(path.join(sessionDir, SESSION_FILES.hashChain));
  const cached = aggregatCache.get(sessionDir);
  if (
    cached !== undefined &&
    events !== null &&
    chain !== null &&
    cached.eventsSize === events.size &&
    cached.eventsMtimeMs === events.mtimeMs &&
    cached.chainSize === chain.size &&
    cached.chainMtimeMs === chain.mtimeMs
  ) {
    return {
      chainValid: cached.chainValid,
      eventCount: cached.eventCount,
      maxRiskLevel: cached.maxRiskLevel,
      setztFort: cached.setztFort,
    };
  }
  const kette = verifyChain(sessionDir);
  const ereignisse = ladeEventsSicher(sessionDir);
  const aggregat: SessionAggregat = {
    chainValid: kette.valid,
    eventCount: kette.eventCount,
    maxRiskLevel: hoechsteRisikostufe(ereignisse),
    setztFort: ereignisse[0]?.start?.continues?.folder ?? null,
  };
  // Nur cachen, wenn beide Dateien eine stabile Kennung haben (sonst könnte ein
  // späterer Lesefehler fälschlich als „unverändert" gelten).
  if (events !== null && chain !== null) {
    aggregatCache.set(sessionDir, {
      ...aggregat,
      eventsSize: events.size,
      eventsMtimeMs: events.mtimeMs,
      chainSize: chain.size,
      chainMtimeMs: chain.mtimeMs,
    });
  } else {
    aggregatCache.delete(sessionDir);
  }
  return aggregat;
}

/**
 * Eindeutiger Referenzwert einer Akte: ihr Pfad innerhalb des Audit-Ordners. Die
 * Session-ID genügt nicht, denn zu einer fortgesetzten Sitzung gibt es mehrere Akten.
 */
function sessionRef(root: string, sessionDir: string): string {
  return path.relative(root, sessionDir).split(path.sep).join('/');
}

/** Liste aller Sessions (optional nach Workspace gefiltert). */
export function listSessionItems(root: string, workspace: string | null): SessionListItem[] {
  const summaries = listSessions(root).filter(
    (s) => workspace === null || s.workspace === workspace,
  );
  return summaries.map((summary) => {
    const aggregat = sessionAggregat(summary.sessionDir);
    const manifest = summary.manifest;
    return {
      ref: sessionRef(root, summary.sessionDir),
      sessionId: manifest?.session.session_id ?? summary.folderName,
      workspace: summary.workspace,
      date: summary.date,
      folderName: summary.folderName,
      agentName: manifest?.session.agent.name ?? 'unbekannt',
      agentModel: manifest?.session.agent.model ?? 'unbekannt',
      eventCount: aggregat.eventCount,
      chainValid: aggregat.chainValid,
      finalized: manifest?.finalized_at != null,
      startedAt: manifest?.session.started_at ?? summary.date,
      maxRiskLevel: aggregat.maxRiskLevel,
      manifestOk: manifest !== null,
      setztFort: aggregat.setztFort,
    };
  });
}

/** Detailinformationen einer Session (Kopfdaten). */
export function getSessionDetail(root: string, ref: string): SessionDetail {
  const sessionDir = resolveContainedSessionDir(ref, root);
  const manifest = loadSessionManifest(sessionDir);
  const kette = verifyChain(sessionDir);
  const selftest = manifest.network_selftest;
  return {
    ref: sessionRef(realpathSync(root), sessionDir),
    sessionId: manifest.session.session_id,
    workspace: manifest.workspace,
    date: manifest.session.started_at.slice(0, 10),
    folderName: path.basename(sessionDir),
    agentName: manifest.session.agent.name,
    agentVersion: manifest.session.agent.version,
    agentModel: manifest.session.agent.model,
    cwd: manifest.session.cwd,
    startedAt: manifest.session.started_at,
    endedAt: manifest.session.ended_at,
    finalized: manifest.finalized_at != null,
    toolVersion: manifest.tool_version,
    redactionMode: manifest.redaction_mode,
    machineName: manifest.machine_name,
    repoHash: manifest.repo_hash,
    hookConfigHash: manifest.hook_config_hash,
    buildHash: manifest.build_hash,
    sbomHash: manifest.sbom_hash,
    chainValid: kette.valid,
    eventCount: kette.eventCount,
    networkSelftest:
      selftest === null
        ? null
        : {
            ranAt: selftest.ran_at,
            outcome: selftestOutcome(selftest),
            details: selftest.details ?? null,
          },
  };
}

/** Formatiert einen redigierten JSON-Wert hübsch (oder null, wenn leer/fehlend). */
function pretty(wert: unknown): string | null {
  if (wert === undefined || wert === null) {
    return null;
  }
  if (typeof wert === 'object' && Object.keys(wert as object).length === 0) {
    return null;
  }
  try {
    return JSON.stringify(wert, null, 2);
  } catch {
    return null;
  }
}

/**
 * Basisname des zugehörigen Diffs aus `git.diff_ref` (z. B.
 * `evidence/diffs/<id>.diff` → `<id>.diff`). Nur der Dateiname wird an den
 * Renderer gereicht — nie der (relative) Pfad, damit der Diff-Kanal ihn strikt
 * als contained Dateinamen behandeln kann.
 */
function diffBasename(diffRef: string | undefined): string | null {
  if (diffRef === undefined || diffRef === '') {
    return null;
  }
  const base = diffRef.split('/').pop() ?? '';
  return /^[A-Za-z0-9._-]+$/.test(base) ? base : null;
}

/** Geänderte Dateien eines Ereignisses; `null` in älteren Akten und ohne Git-Projekt. */
function dateiAenderungen(git: AuditEvent['git']): FileChanges | null {
  if (git?.compared_to === undefined) return null;
  const files = (git.files ?? []).map((datei) => ({
    path: datei.path,
    change: datei.change,
    changedBefore: datei.changed_before === true,
  }));
  return {
    seitVorDerAktion: git.compared_to === 'before-action',
    files,
    total: git.files_total ?? files.length,
  };
}

/** Belegter Ausgang der Aktion, zu der ein Ereignis gehört. */
function ausgangFuer(
  aktion: ActionRecord | undefined,
): Pick<EventItem, 'actionOutcome' | 'actionPrevented'> {
  return {
    actionOutcome: aktion === undefined ? null : describeOutcome(aktion),
    actionPrevented: aktion !== undefined && wasPrevented(aktion),
  };
}

/** Events einer Session (bereits redigiert) für Timeline/Event-Detail. */
export function getSessionEvents(root: string, ref: string): EventItem[] {
  const sessionDir = resolveContainedSessionDir(ref, root);
  const { events, policyDecisions } = loadSession(sessionDir);
  const aktionen = new Map<string, ActionRecord>();
  for (const aktion of summarizeActions(events, { policyDecisions })) {
    for (const event of aktion.events) aktionen.set(event.event_id, aktion);
  }
  return events.map((event) => ({
    eventId: event.event_id,
    // Ältere Akten führen auch eine Bitte um Freigabe als `approval.blocked`.
    eventType: isApprovalRequest(event) ? 'approval.requested' : event.event_type,
    ...ausgangFuer(aktionen.get(event.event_id)),
    observedAt: event.time.observed_at,
    riskLevel: event.risk.level,
    riskScore: event.risk.score,
    riskSignals: event.risk.signals,
    summary: event.explanation.summary,
    basis: event.explanation.basis,
    toolName: event.tool?.name ?? null,
    toolInput: pretty(event.tool?.input_redacted),
    toolOutput: pretty(event.tool?.response_redacted),
    // Vom Agenten AUSGEGEBENES Reasoning (redigiert) — Modell-Ausgabe, kein
    // interner Gedanke. Nur bei assistant.reasoning gesetzt.
    reasoning: event.reasoning?.text_redacted ?? null,
    eventHash: event.integrity?.event_hash ?? null,
    diffRef: diffBasename(event.git?.diff_ref),
    fileChanges: dateiAenderungen(event.git),
    json: JSON.stringify(event, null, 2),
  }));
}

/**
 * Obergrenze für eine im Manifest verankerte Datei (Schutz vor Read-DoS, z. B.
 * ein als Dateiname getarnter Verweis auf /dev/zero). Session-Belege liegen weit
 * darunter; alles Größere gilt als manipuliert und wird verweigert.
 */
const MAX_MANIFEST_DATEI_BYTES = 256 * 1024 * 1024;

/**
 * Fail-closed-Leser für die Manifest-Datei-Hash-Prüfung: liefert die Bytes NUR,
 * wenn `name` eine reguläre Datei INNERHALB von `realSessionDir` bezeichnet.
 * `name` stammt aus den (potentiell manipulierten) `manifest.files`-Schlüsseln
 * und ist deshalb nicht vertrauenswürdig — verweigert (null) wird jeder Name mit
 *   - Pfadnavigation (`.`/`..`), leerem Namensteil, Backslash oder Null-Byte,
 *   - absolutem Anteil,
 *   - Symlink an irgendeiner Stelle des Pfads (realpath ≠ lexikalisches Ziel),
 *   - Nicht-Datei-Typ (Verzeichnis, Gerätedatei …) oder Übergröße.
 * So ist ein Ausbruch aus der Audit-Wurzel bzw. ein Datei-Existenz-/Hash-Orakel
 * für das übrige Dateisystem ausgeschlossen.
 */
/**
 * Löst `name` fail-closed zu einem symlink-freien Realpfad INNERHALB von
 * `realSessionDir` auf und liefert dessen `Stats` — oder `null` bei jeder der in
 * {@link leseManifestDateiContained} beschriebenen Verletzungen. Gemeinsame
 * Containment-Basis für den Voll-Read UND die reine Größenermittlung, damit die
 * Sicherheitsprüfung an genau EINER Stelle gepflegt wird.
 */
function statContained(
  realSessionDir: string,
  name: string,
): { real: string; size: number } | null {
  if (name === '' || name.includes('\0') || name.includes('\\') || path.isAbsolute(name)) {
    return null;
  }
  const segmente = name.split('/');
  if (segmente.some((seg) => seg === '' || seg === '.' || seg === '..')) {
    return null;
  }
  const ziel = path.join(realSessionDir, ...segmente);
  let real: string;
  try {
    real = realpathSync(ziel);
  } catch {
    return null; // existiert nicht / nicht auflösbar → fail-closed
  }
  // Jeder Symlink irgendwo im Pfad ändert die realpath-Auflösung → Ungleichheit
  // → verweigern (Symlinks nie folgen).
  if (real !== ziel) {
    return null;
  }
  let stat;
  try {
    stat = statSync(real);
  } catch {
    return null;
  }
  if (!stat.isFile() || stat.size > MAX_MANIFEST_DATEI_BYTES) {
    return null;
  }
  return { real, size: stat.size };
}

/**
 * Reine Größe (Bytes) einer contained gelesenen Datei ODER `null` (gleiche
 * fail-closed-Regeln wie {@link leseManifestDateiContained}). Für Index-/
 * Listenzwecke, die NUR die Größe brauchen — ohne die Datei (bis 256 MB)
 * vollständig in den Speicher zu lesen (DoS-Schutz beim Öffnen der Diff-Liste).
 */
export function groesseManifestDateiContained(realSessionDir: string, name: string): number | null {
  return statContained(realSessionDir, name)?.size ?? null;
}

export function leseManifestDateiContained(realSessionDir: string, name: string): Buffer | null {
  const treffer = statContained(realSessionDir, name);
  if (treffer === null) {
    return null;
  }
  return readFileSync(treffer.real);
}

/** Integritätsprüfung einer Session (Hash-Kette + Manifest-Datei-Hashes). */
export function verifySessionResult(root: string, ref: string): VerifyResult {
  const sessionDir = resolveContainedSessionDir(ref, root);
  const kette = verifyChain(sessionDir);

  let manifestChecked = false;
  let manifestValid = true;
  let manifestMismatches: string[] = [];
  try {
    // resolveContainedSessionDir liefert bereits einen realpath; defensiv erneut
    // auflösen, damit der Basispfad des Lesers garantiert symlink-frei ist.
    const realSessionDir = realpathSync(sessionDir);
    const manifest = loadSessionManifest(sessionDir);
    const check = verifyManifestFileHashes(manifest, (name) =>
      leseManifestDateiContained(realSessionDir, name),
    );
    manifestChecked = check.finalized;
    manifestMismatches = check.mismatches;
    manifestValid = check.mismatches.length === 0;
  } catch {
    manifestChecked = false;
    manifestValid = false;
    manifestMismatches = ['Manifest ist nicht lesbar oder ungültig.'];
  }

  return {
    valid: kette.valid && manifestValid,
    eventCount: kette.eventCount,
    brokenAtIndex: kette.brokenAtIndex ?? null,
    brokenEventId: kette.brokenEventId ?? null,
    reason: kette.reason ?? null,
    manifestChecked,
    manifestValid,
    manifestMismatches,
  };
}

/** Alle Workspaces mit Sessionzahl. */
export function getWorkspaceItems(root: string): WorkspaceItem[] {
  const counts = new Map<string, number>();
  for (const s of listSessions(root)) {
    counts.set(s.workspace, (counts.get(s.workspace) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([name, sessionCount]) => ({ name, sessionCount }));
}

/** Liest ein Claude-settings.json und ermittelt den Hook-Status (fail-safe). */
function inspectClaudeScope(scope: 'user' | 'project', basis: string): HookStatus {
  let pfad = '';
  try {
    pfad =
      scope === 'user'
        ? resolveClaudeSettingsPath('user', { home: basis })
        : resolveClaudeSettingsPath('project', { cwd: basis });
  } catch {
    return { scope, installiert: false, ereignisse: 0, hookConfigHash: null, pfad: '' };
  }
  const base: HookStatus = { scope, installiert: false, ereignisse: 0, hookConfigHash: null, pfad };
  if (!existsSync(pfad)) {
    return base;
  }
  let settings: unknown;
  try {
    settings = JSON.parse(readFileSync(pfad, 'utf8'));
  } catch {
    return base;
  }
  const entries = hookEntries(settings);
  if (entries.length === 0) {
    return base;
  }
  return {
    scope,
    installiert: true,
    ereignisse: new Set(entries.map((e) => e.event)).size,
    hookConfigHash: computeHookConfigHash(settings),
    pfad,
  };
}

/**
 * Prüft, ob in einem Scope auditwall-Codex-Hooks in `.codex/hooks.json`
 * installiert sind (fail-safe: false bei fehlender/kaputter Datei). Belegbare
 * Grundlage für den Codex-Adapter-Status in der Beleg-Ansicht — statt eines
 * fixen „geplant".
 */
function codexScopeInstalliert(scope: 'user' | 'project', opts: BelegOptions): boolean {
  let pfad = '';
  try {
    pfad = resolveCodexHooksPath(scope, opts);
  } catch {
    return false;
  }
  if (!existsSync(pfad)) {
    return false;
  }
  try {
    const root: unknown = JSON.parse(readFileSync(pfad, 'utf8'));
    return hooksInstalled(root);
  } catch {
    return false;
  }
}

/** Redaktionsmodus aus der Konfiguration lesen (fail-safe: Default ohne Schreiben). */
function leseRedaktionsmodus(root: string): RedactionMode {
  try {
    return loadConfig(root).redaction_mode;
  } catch {
    return DEFAULT_REDACTION_MODE;
  }
}

/** Beleg-Ansicht — alle Vertrauensfelder. */
export function getBelegInfo(root: string, opts: BelegOptions): BelegInfo {
  const summaries = listSessions(root);

  // Hash-Ketten-Status aggregiert über alle Sessions.
  let gueltig = 0;
  let ungueltig = 0;
  let packs = 0;
  let letzterSelbsttest: BelegInfo['letzterSelbsttest'] = null;
  for (const s of summaries) {
    const kette = verifyChain(s.sessionDir);
    if (kette.valid) {
      gueltig += 1;
    } else {
      ungueltig += 1;
    }
    if (existsSync(path.join(s.sessionDir, 'export', 'audit-pack.zip'))) {
      packs += 1;
    }
    const st = s.manifest?.network_selftest;
    if (st != null && (letzterSelbsttest === null || st.ran_at > letzterSelbsttest.ranAt)) {
      letzterSelbsttest = { ranAt: st.ran_at, outcome: selftestOutcome(st) };
    }
  }

  // Signaturstatus / Fingerprint aus dem lokalen Ed25519-Schlüssel.
  let signaturstatus = 'Kein Signierschlüssel vorhanden (wird bei Bedarf lokal erzeugt).';
  let fingerprint: string | null = null;
  try {
    fingerprint = publicKeyFingerprint(loadPublicKey(root));
    signaturstatus = 'Signierschlüssel vorhanden (Ed25519); Exporte werden lokal signiert.';
  } catch {
    // Kein Schlüssel — Defaults bleiben stehen.
  }

  const hooks = [inspectClaudeScope('user', opts.home), inspectClaudeScope('project', opts.cwd)];
  const claudeAktiv = hooks.some((h) => h.installiert);
  const codexAktiv = codexScopeInstalliert('user', opts) || codexScopeInstalliert('project', opts);
  const redaktionsmodus = leseRedaktionsmodus(root);

  const claudeCoverage = adapterCoverage(CLAUDE_AGENT_NAME);
  const codexCoverage = adapterCoverage(CODEX_AGENT_NAME);

  return {
    produktVersion: opts.productVersion,
    buildHash: opts.buildHash,
    sbomHash: resolveSbomHash({ file: opts.sbomFile ?? null }),
    installationspfad: opts.installationsPfad,
    auditDatenpfad: root,
    aktiveAdapter: [
      {
        name: claudeCoverage.label,
        status: claudeAktiv ? 'aktiv (Hooks installiert)' : 'nicht installiert',
        erfassungsgrad: claudeCoverage.kurz,
      },
      {
        name: codexCoverage.label,
        status: codexAktiv
          ? 'aktiv (Codex-Hooks installiert)'
          : 'verfügbar, nicht installiert (Codex-Hooks nicht eingerichtet)',
        erfassungsgrad: codexCoverage.kurz,
      },
    ],
    hooks,
    portOffen: false,
    portHinweis: 'Kein Port offen. AuditWall startet keinen Server und lauscht auf keinem Port.',
    netzwerkzugriffeBeobachtet: false,
    netzwerkHinweis:
      'AuditWall baut selbst keine Verbindungen auf. Prüfbar über den Netzwerk-Selbsttest ' +
      'und den Verbindungsmonitor des Betriebssystems.',
    letzterSelbsttest,
    redaktionsmodus,
    redaktionsmodusLabel: REDAKTIONSMODUS_LABEL[redaktionsmodus] ?? String(redaktionsmodus),
    hashKette: { sessions: summaries.length, gueltig, ungueltig },
    signaturstatus,
    fingerprint,
    exportStatus: { packs },
    agentCloudHinweis:
      'AuditWall sendet keine Daten. Agenten können je nach Konfiguration Daten an ' +
      'Modellanbieter senden.',
    freeForeverHinweis: 'Keine Lizenz, kein Account, keine Telemetrie, keine Bezahlschranke.',
  };
}

/** Relativer, redigierter Ablageort der policy.json (kein absoluter Pfad-Leak). */
function policyRelPfad(root: string): string {
  return path.relative(root, policyConfigPath(root)).split(path.sep).join('/');
}

/**
 * Baut das vollständige, editierbare Policy-Modell aus den Standardregeln und
 * der (bereits validierten) Konfiguration. Dateifrei und deterministisch —
 * damit unter vitest ohne Electron prüfbar. Zeigt AUCH deaktivierte
 * Standardregeln (mit `enabled:false`), damit der Editor sie wieder aktivieren
 * kann.
 */
export function buildPolicyView(
  root: string,
  config: PolicyConfig,
  warnings: string[],
): PolicyView {
  const entries = new Map((config.rules ?? []).map((e) => [e.id, e] as const));
  const standardIds = new Set(STANDARD_RULES.map((r) => r.id));
  const rules: PolicyView['rules'] = [];

  for (const rule of STANDARD_RULES) {
    const entry = entries.get(rule.id);
    rules.push({
      id: rule.id,
      kategorie: rule.kategorie,
      aktion: entry?.aktion ?? rule.aktion,
      beschreibung: entry?.beschreibung ?? rule.beschreibung,
      standard: true,
      standardAktion: rule.aktion,
      enabled: entry?.enabled !== false,
    });
  }

  for (const entry of config.rules ?? []) {
    if (standardIds.has(entry.id) || entry.enabled === false) {
      continue;
    }
    rules.push({
      id: entry.id,
      kategorie: entry.kategorie ?? 'sensibler-code',
      aktion: entry.aktion ?? 'flag',
      beschreibung: entry.beschreibung ?? `Benutzerdefinierte Regel ${entry.id}.`,
      standard: false,
      standardAktion: null,
      enabled: true,
    });
  }

  return { rules, warnings, policyPfad: policyRelPfad(root), policyOrt: policyRelPfad(root) };
}

/** Aufgelöste Policy (Standardregeln + policy.json) für den Policy-Editor. */
export function getPolicyView(root: string): PolicyView {
  let config: PolicyConfig = {};
  let warnings: string[] = [];
  try {
    config = loadPolicyConfig(root);
    warnings = resolvePolicy(config).warnings;
  } catch (fehler) {
    warnings = [`Policy konnte nicht geladen werden: ${fehlerText(fehler)}`];
  }
  return buildPolicyView(root, config, warnings);
}

/**
 * Beschreibt die Änderungen zwischen zwei Policy-Modellen menschenlesbar
 * (für das Audit-Ereignis). Deterministisch, ohne Wanduhr.
 */
export function policyAenderungen(vorher: PolicyView, nachher: PolicyView): string[] {
  const alt = new Map(vorher.rules.map((r) => [r.id, r] as const));
  const neu = new Map(nachher.rules.map((r) => [r.id, r] as const));
  const aenderungen: string[] = [];
  for (const [id, n] of neu) {
    const a = alt.get(id);
    if (a === undefined) {
      aenderungen.push(`Regel »${id}« hinzugefügt (Aktion ${n.aktion}).`);
      continue;
    }
    if (a.enabled !== n.enabled) {
      aenderungen.push(`Regel »${id}« ${n.enabled ? 'aktiviert' : 'deaktiviert'}.`);
    }
    if (a.aktion !== n.aktion) {
      aenderungen.push(`Regel »${id}«: Aktion ${a.aktion} → ${n.aktion}.`);
    }
  }
  for (const [id] of alt) {
    if (!neu.has(id)) {
      aenderungen.push(`Regel »${id}« entfernt.`);
    }
  }
  return aenderungen;
}

/**
 * Schreibt einen neuen policy.json-Inhalt contained nach `<root>/.auditwall/`
 * und hängt ein hash-verkettetes Audit-Ereignis an. Der Aufrufer (Dispatcher)
 * hat `config` bereits Zod-validiert (fail-closed an der Vertrauensgrenze).
 * `observedAt` wird injiziert, damit die getestete Ausgabe deterministisch
 * bleibt (kein Date.now()).
 */
export function savePolicyConfig(
  root: string,
  config: PolicyConfig,
  observedAt: string,
): PolicySaveResult {
  const vorher = getPolicyView(root);

  // Benutzerdefinierte Regeln (mit ihren match-Blöcken) aus der bestehenden
  // policy.json bewahren — der Editor bearbeitet nur die Standardregeln und darf
  // eigene Regeln nicht versehentlich löschen. Die eingehenden Einträge des
  // Renderers sind die maßgeblichen Standard-Überschreibungen.
  const standardIds = new Set(STANDARD_RULES.map((r) => r.id));
  let bestehendeCustom: PolicyConfig['rules'] = [];
  try {
    bestehendeCustom = (loadPolicyConfig(root).rules ?? []).filter((e) => !standardIds.has(e.id));
  } catch {
    bestehendeCustom = [];
  }
  const eingehendeStandard = (config.rules ?? []).filter((e) => standardIds.has(e.id));
  const finalConfig: PolicyConfig = {
    ...config,
    rules: [...(bestehendeCustom ?? []), ...eingehendeStandard],
  };

  // Konfig-Ordner sicherstellen und contained schreiben.
  const dir = configDir(root);
  ordnerAnlegen(dir);
  assertInsideRoot(dir, root);
  writeDateiSicher(policyConfigPath(root), `${JSON.stringify(finalConfig, null, 2)}\n`);

  const warnings = resolvePolicy(finalConfig).warnings;
  const nachher = buildPolicyView(root, finalConfig, warnings);
  const aenderungen = policyAenderungen(vorher, nachher);
  const summary =
    aenderungen.length === 0
      ? 'Policy gespeichert (keine wirksame Änderung).'
      : `Policy geändert: ${aenderungen.join(' ')}`;

  const entry = appendPolicyAuditEntry(root, {
    observedAt,
    summary,
    ruleCount: (finalConfig.rules ?? []).length,
    changes: aenderungen,
  });

  return {
    policy: nachher,
    auditEreignis: {
      observedAt: entry.observed_at,
      summary: entry.summary,
      entryHash: entry.entry_hash,
    },
    aenderungen,
  };
}

/** Liest eine Session-Datei als Text (oder null) für den Readiness-Report. */
function leseDatei(sessionDir: string, name: string): string | null {
  const pfad = path.join(sessionDir, name);
  try {
    return existsSync(pfad) ? readFileSync(pfad, 'utf8') : null;
  } catch {
    return null;
  }
}

/** Audit-Readiness-Report für die UI (Markdown + HTML). */
export function getReadinessView(root: string, workspace: string | null): ReadinessView {
  const summaries = listSessions(root).filter(
    (s) => workspace === null || s.workspace === workspace,
  );
  const sessions: RawSessionFiles[] = summaries.map((summary) => ({
    folderName: summary.folderName,
    manifestJson: leseDatei(summary.sessionDir, SESSION_FILES.manifest),
    eventsJsonl: leseDatei(summary.sessionDir, SESSION_FILES.events),
    hashChainJsonl: leseDatei(summary.sessionDir, SESSION_FILES.hashChain),
    redactionsJsonl: leseDatei(summary.sessionDir, SESSION_FILES.redactions),
    policyDecisionsJsonl: leseDatei(summary.sessionDir, SESSION_FILES.policyDecisions),
    repoHasAiRules: null,
  }));
  const report = buildReadinessReport({
    workspace: workspace ?? 'alle Workspaces',
    sessions,
  });
  return {
    markdown: report.markdown,
    html: report.html,
    workspace,
    sessionCount: sessions.length,
  };
}

/** Informationen für die Netzwerk-Selbsttest-Ansicht (Platzhalter in Stufe 1). */
export function getSelftestInfo(): SelftestInfo {
  return {
    hinweis:
      'AuditWall arbeitet lokal und offline. Den Selbsttest kannst du hier ausführen. ' +
      'Unten stehen außerdem Wege, das selbst zu prüfen.',
    portOffen: false,
    checks: [
      {
        titel: 'Kein Port, kein Server',
        status: 'bestätigt',
        details: [
          'AuditWall startet keinen Server und öffnet keinen Port.',
          'Prüfbar mit dem OS-Verbindungsmonitor (macOS: „lsof -i", Linux: „ss -tup",',
          'Windows: Ressourcenmonitor → Netzwerk).',
        ],
      },
      {
        titel: 'Offline-Test',
        status: 'anleitung',
        details: [
          'Netzwerk komplett deaktivieren (WLAN aus, Kabel ziehen) und AuditWall',
          'normal weiterbenutzen. Alle Funktionen laufen unverändert.',
        ],
      },
      {
        titel: 'Grenze',
        status: 'hinweis',
        details: [
          'Der Selbsttest prüft AuditWall selbst. Die aufgezeichneten Agenten',
          '(z. B. Claude Code) verbinden sich weiterhin mit ihrer eigenen Cloud.',
        ],
      },
    ],
  };
}

/** Obergrenze der an den Renderer gereichten Diff-Textlänge (Anzeige-DoS-Schutz). */
const MAX_DIFF_ANZEIGE_BYTES = 512 * 1024;

/** Verfügbare Datei-Diffs einer Session (aus evidence/diffs/, contained, fail-safe). */
export function getDiffIndex(root: string, ref: string): DiffIndex {
  const sessionDir = resolveContainedSessionDir(ref, root);
  const realDir = realpathSync(sessionDir);
  const diffsDir = path.join(realDir, 'evidence', 'diffs');
  const diffs: DiffIndex['diffs'] = [];
  let eintraege: Dirent[];
  try {
    eintraege = readdirSync(diffsDir, { withFileTypes: true });
  } catch {
    return { ref, diffs: [] }; // kein diffs-Ordner → leer (kein Fehler)
  }
  for (const eintrag of eintraege) {
    if (!eintrag.isFile() || !/^[A-Za-z0-9._-]+$/.test(eintrag.name)) {
      continue;
    }
    // Nur die Größe interessiert hier — contained ermitteln (fängt Symlinks/
    // Übergröße ab), OHNE die Datei (bis 256 MB) komplett in den Speicher zu lesen.
    const groesse = groesseManifestDateiContained(realDir, `evidence/diffs/${eintrag.name}`);
    if (groesse === null) {
      continue;
    }
    diffs.push({ id: eintrag.name, sizeBytes: groesse });
  }
  diffs.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { ref, diffs };
}

/**
 * Roher Diff-Text einer contained gelesenen Diff-Datei. Der Renderer parst und
 * escaped ihn sicher (Preact rendert Textknoten automatisch escaped). Fail-closed:
 * ein nicht contained lesbarer `diffId` (Traversal/Symlink/Übergröße) wirft
 * {@link PathContainmentError}.
 */
export function getDiffContent(root: string, ref: string, diffId: string): DiffContent {
  const sessionDir = resolveContainedSessionDir(ref, root);
  const realDir = realpathSync(sessionDir);
  const bytes = leseManifestDateiContained(realDir, `evidence/diffs/${diffId}`);
  if (bytes === null) {
    throw new PathContainmentError(`Kein Diff »${diffId}« in dieser Session gefunden.`);
  }
  const gekuerzt = bytes.length > MAX_DIFF_ANZEIGE_BYTES;
  const text = (gekuerzt ? bytes.subarray(0, MAX_DIFF_ANZEIGE_BYTES) : bytes).toString('utf8');
  return { id: diffId, text, gekuerzt };
}

/**
 * Führt den lokalen Netzwerk-Selbsttest aus (Logik aus @auditwall/cli, läuft
 * vollständig offline) und mappt das Ergebnis auf die serialisierbare
 * Renderer-Sicht. Die reine Mapping-Funktion {@link toSelftestRunResult} ist
 * separat testbar (deterministisch für ein gegebenes Ergebnis).
 */
export function runSelftestNow(): SelftestRunResult {
  return toSelftestRunResult(runNetworkSelftest());
}

/** Mappt ein SelftestResult (@auditwall/cli) auf die Renderer-Sicht (rein). */
export function toSelftestRunResult(result: {
  outcome: SelftestOutcome;
  ranAt: string;
  checks: ReadonlyArray<{ id: string; titel: string; status: string; details: string[] }>;
}): SelftestRunResult {
  return {
    outcome: result.outcome,
    ranAt: result.ranAt,
    checks: result.checks.map((c) => ({
      id: c.id,
      titel: c.titel,
      status: c.status,
      details: [...c.details],
    })),
  };
}

/**
 * POSIX-Pfad einer Datei relativ zur (real aufgelösten) Audit-Wurzel — kein
 * absoluter Pfad-Leak. `real` MUSS bereits ein Realpfad sein (wie ihn
 * resolveContainedSessionDir/realpathSync liefern), damit die Relativierung
 * auch bei symbolisch verlinkten Wurzeln (z. B. /var → /private/var unter macOS)
 * korrekt bleibt.
 */
function relZuRoot(realRoot: string, ziel: string): string {
  return path.relative(realRoot, ziel).split(path.sep).join('/');
}

/** Ersetzt alles außer `[A-Za-z0-9._-]` durch `_` (sichere Dateinamen). */
function sichererDateiname(wert: string): string {
  return wert.replace(/[^A-Za-z0-9._-]+/g, '_') || 'alle';
}

/**
 * Löst einen Export aus (Audit-Pack, Management-Report oder Readiness) und
 * schreibt die Artefakte contained in die Audit-Wurzel. Liefert den Ablageort
 * RELATIV zur Wurzel zurück (kein absoluter Pfad-Leak) sowie — beim Audit-Pack —
 * den Signatur-Fingerprint. Der Rohdaten-Export muss vom Aufrufer (Dispatcher)
 * bereits bestätigt worden sein (fail-closed).
 */
export function runExport(root: string, request: ExportRequest): ExportResult {
  const realRoot = realpathSync(root);
  if (request.kind === 'audit-pack') {
    const sessionDir = resolveContainedSessionDir(request.ref, root);
    const real = realpathSync(sessionDir);
    const result = buildAuditPack(real, { root, includeRaw: request.includeRaw });
    const exportDir = path.join(real, 'export');
    ordnerAnlegen(exportDir);
    const ziel = path.join(exportDir, AUDIT_PACK_FILENAME);
    assertInsideRoot(exportDir, root);
    writeFileSync(ziel, result.zipBytes);
    const rel = relZuRoot(realRoot, ziel);
    return {
      kind: 'audit-pack',
      rawIncluded: result.rawVaultIncluded,
      fingerprint: result.fingerprint,
      location: rel,
      artifacts: [{ name: AUDIT_PACK_FILENAME, relPath: rel }],
      hinweis: result.rawVaultIncluded
        ? 'Rohdaten-Tresor eingeschlossen, das Pack enthält die verschlüsselten Rohdaten.'
        : 'Redigierter Standard-Export (ohne Rohdaten-Tresor).',
    };
  }

  if (request.kind === 'management-report') {
    const sessionDir = resolveContainedSessionDir(request.ref, root);
    const real = realpathSync(sessionDir);
    const geladen = loadSession(real);
    const kette = verifyChain(real);
    const report = buildManagementReport(geladen.events, geladen.manifest, {
      chainStatus: kette.valid ? 'gültig' : 'ungültig',
      policyDecisions: geladen.policyDecisions,
    });
    const exportDir = path.join(real, 'export');
    ordnerAnlegen(exportDir);
    assertInsideRoot(exportDir, root);
    const htmlZiel = path.join(exportDir, 'management-report.html');
    const pdfZiel = path.join(exportDir, 'management-report.pdf');
    writeFileSync(htmlZiel, report.html, 'utf8');
    writeFileSync(pdfZiel, report.pdf);
    return {
      kind: 'management-report',
      rawIncluded: false,
      fingerprint: null,
      location: relZuRoot(realRoot, htmlZiel),
      artifacts: [
        { name: 'management-report.html', relPath: relZuRoot(realRoot, htmlZiel) },
        { name: 'management-report.pdf', relPath: relZuRoot(realRoot, pdfZiel) },
      ],
      hinweis: 'Management-Report (HTML + PDF) lokal erzeugt: keine Datenübertragung.',
    };
  }

  // Readiness-Export (Workspace-Ebene).
  const view = getReadinessView(root, request.workspace);
  const exportDir = path.join(realRoot, 'export');
  ordnerAnlegen(exportDir);
  assertInsideRoot(exportDir, root);
  const basis = `readiness-${sichererDateiname(request.workspace ?? 'alle')}`;
  const mdZiel = path.join(exportDir, `${basis}.md`);
  const htmlZiel = path.join(exportDir, `${basis}.html`);
  writeFileSync(mdZiel, view.markdown, 'utf8');
  writeFileSync(htmlZiel, view.html, 'utf8');
  return {
    kind: 'readiness',
    rawIncluded: false,
    fingerprint: null,
    location: relZuRoot(realRoot, mdZiel),
    artifacts: [
      { name: `${basis}.md`, relPath: relZuRoot(realRoot, mdZiel) },
      { name: `${basis}.html`, relPath: relZuRoot(realRoot, htmlZiel) },
    ],
    hinweis: 'Audit-Readiness-Report lokal erzeugt: keine Datenübertragung.',
  };
}

/** Kurze, harmlose Fehlermeldung (nie Stacktrace/Pfad-Leak an den Renderer). */
export function fehlerText(fehler: unknown): string {
  return fehler instanceof Error ? fehler.message : String(fehler);
}
