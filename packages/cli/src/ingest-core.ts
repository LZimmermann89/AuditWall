/**
 * ingest-core.ts — die gemeinsame Kern-Verarbeitung eines Roh-Events.
 *
 * Dieselbe Logik nutzen `auditwall ingest` (stdin → EIN Event) UND der
 * Hook-Runner `auditwall hook` (Claude-Hook-JSON → normalisiertes Event).
 * Statt die Beweis-Pipeline zu duplizieren, rufen beide {@link ingestRawEvent}
 * auf. Der Ablauf ist immer gleich:
 *
 *   1. Session öffnen (session.start / keine offene Session) oder fortsetzen,
 *   2. optionale Anreicherung (`enrich`, z. B. Git-Evidenz des Hook-Runners),
 *   3. Inhalte gemäß Redaktionsmodus redigieren (Redactor),
 *   4. deterministische Erklärung erzeugen (Explainer),
 *   5. Event append-only an die Hash-Kette anhängen (Audit Store),
 *   6. Redaktionsfunde in `redactions.jsonl` + `redaction.applied`-Event,
 *   7. `session.md` aktualisieren; bei `session.end` die Session finalisieren.
 *
 * Alles vollständig lokal: kein Netzwerk, kein Port, keine Telemetrie.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import {
  CONFIG_DIR_NAME,
  SCHEMA_VERSION,
  SESSION_FILES,
  SessionStore,
  appendDateiSicher,
  listSessionsById,
  loadSession,
  newEventId,
  ordnerAnlegen,
  readLastEventHash,
  resolveSbomHash,
  toolCommand,
  toolFilePaths,
  ulid,
  withOpenLock,
  type AuditEvent,
  type AuditEventInput,
  type JsonValue,
  type RedactionMode as ConfigRedactionMode,
  type SessionManifest,
  type SessionSummary,
} from '@auditwall/audit-store';
import { explain, type ExplainInput } from '@auditwall/explainer';
import {
  applyRedactionMode,
  buildRedactionEntries,
  redactText,
  writeRedactionReport,
  writeVaultBlob,
  type RedactionFinding,
  type RedactionMode as RedactorMode,
} from '@auditwall/redactor';

import { CliError } from './context.js';
import type { RawIngestEvent } from './raw-event.js';
import { findOpenSession } from './session-lookup.js';

/** Abbildung Konfigurations-Modus (1|2|3) → Redactor-Modus. */
const REDACTOR_MODE: Record<ConfigRedactionMode, RedactorMode> = {
  1: 'minimal',
  2: 'standard',
  3: 'vollbeleg',
};

/** Umgebungsvariable mit der lokalen Vault-Passphrase (nur Modus 3). */
export const PASSPHRASE_ENV = 'AUDITWALL_PASSPHRASE';

/** Dateiname des durablen Lücken-Markers (verworfene Ereignisse). */
export const DROPPED_EVENTS_FILE = 'dropped-events.jsonl';

/** Informationen zu einem nicht protokollierten (verworfenen) Ereignis. */
export interface DroppedEventInfo {
  /** Normalisierter event_type des verlorenen Ereignisses. */
  event_type: string;
  /** Session-Bezug, falls bekannt. */
  session_id?: string;
  /** Policy-Aktion (z. B. `block`), falls eine Entscheidung vorlag. */
  aktion?: string;
  /** IDs der ausgelösten Regeln (nur statische IDs, nie Rohwerte). */
  matched_rule_ids?: string[];
  /** Fehlermeldung (Grund der verworfenen Protokollierung). */
  error: string;
}

/**
 * Schreibt einen durablen, append-only Lücken-Marker nach
 * `<root>/.auditwall/dropped-events.jsonl`, wenn die reguläre Protokollierung
 * fehlschlägt (nicht beschreibbarer Session-Ordner, volle Platte, Symlink-
 * Falle). Ohne diesen Marker verschwänden verworfene — auch sicherheits-
 * relevante — Ereignisse spurlos, und `verify` meldete weiterhin „GÜLTIG",
 * obwohl die Akte unvollständig ist (Sprache: „Ereignisse konnten
 * nicht protokolliert werden — Akte unvollständig").
 *
 * Enthält KEINE Rohwerte (kein Kommando, kein Output) — nur
 * event_type, Session-Bezug, Policy-Aktion, statische Regel-IDs und den
 * Fehlertext. Best-effort: wirft nie; liefert `true`, wenn der Marker
 * geschrieben werden konnte.
 *
 * GRENZE: Der Marker liegt AUSSERHALB der Hash-Kette (die
 * verworfenen Events sind nie in die Kette eingegangen) und ist NICHT
 * tamper-evident — wer Schreibzugriff hat, kann `dropped-events.jsonl` löschen
 * oder kürzen; danach meldet `verify` wieder „GÜLTIG". Der Marker ist ein
 * best-effort-Hinweis auf Unvollständigkeit, kein manipulationssicherer
 * Nachweis.
 */
export function recordDroppedEvent(root: string, info: DroppedEventInfo): boolean {
  try {
    const verzeichnis = path.join(root, CONFIG_DIR_NAME);
    ordnerAnlegen(verzeichnis);
    const zeile = { recorded_at: new Date().toISOString(), ...info };
    appendDateiSicher(path.join(verzeichnis, DROPPED_EVENTS_FILE), `${JSON.stringify(zeile)}\n`);
    return true;
  } catch {
    return false;
  }
}

/** Liest die Anzahl durabler Lücken-Marker (verworfene Ereignisse) unter `root`. */
export function countDroppedEvents(root: string): number {
  try {
    const pfad = path.join(root, CONFIG_DIR_NAME, DROPPED_EVENTS_FILE);
    return readFileSync(pfad, 'utf8')
      .split('\n')
      .filter((z) => z.trim() !== '').length;
  } catch {
    return 0;
  }
}

/**
 * Workspace-Namen exakt wie der Audit Store bereinigen, damit Lookup
 * (Ordnername) und Anlage (openSession) denselben Ordner treffen.
 */
export function sanitizeWorkspace(wert: string): string {
  const bereinigt = wert.replaceAll(/[^A-Za-z0-9._-]+/g, '-').replaceAll(/^[-.]+|[-.]+$/g, '');
  return bereinigt === '' ? 'default' : bereinigt;
}

/** Kontext, den ein `enrich`-Callback des Aufrufers erhält (z. B. Git-Evidenz). */
export interface EnrichContext {
  /** Das (noch unredigierte) Rohevent — darf vom Callback mutiert werden. */
  rawEvent: RawIngestEvent;
  /** Der aufgelöste Session-Ordner (existiert bereits). */
  sessionDir: string;
  /** Die für dieses Event vergebene ID (für Evidenz-Dateinamen). */
  eventId: string;
  /** Der aktive Redaktionsmodus der Session (für die Evidenz-Redaktion). */
  redactionMode: ConfigRedactionMode;
}

/**
 * Ein `enrich`-Callback reichert das Rohevent an (z. B. Git-Evidenz) und darf
 * dabei entstandene Redaktionsfunde zurückgeben — sie werden wie alle anderen
 * in `redactions.jsonl` protokolliert.
 */
export type EnrichCallback = (ctx: EnrichContext) => readonly RedactionFinding[] | void;

/** Optionen für {@link ingestRawEvent}. */
export interface IngestOptions {
  /** Audit-Root (`AUDITWALL_HOME` bzw. `~/AuditWall`). */
  root: string;
  /** Bereits bereinigter Workspace-Name (siehe {@link sanitizeWorkspace}). */
  workspace: string;
  /**
   * `true`, wenn der Workspace ausdrücklich genannt ist (`--workspace`). Nur dann
   * zählen allein die Akten dieses Workspaces. Sonst bestimmt die Session-ID die
   * Akte: Ein Agent wechselt während der Sitzung den Ordner, und die Akte darf
   * dabei nicht zerfallen.
   */
  workspaceVorgegeben?: boolean;
  /** Session-Bezug (aus `--session` bzw. `session_id` des Rohevents). */
  requestedSessionId: string | undefined;
  /** Redaktionsmodus aus der globalen Konfiguration. */
  configMode: ConfigRedactionMode;
  /** Version der aufrufenden CLI (Manifest `tool_version`). */
  toolVersion: string;
  /** Arbeitsverzeichnis des Aufrufs (Fallback für `cwd`). */
  cwd: string;
  /** Vault-Passphrase (nur Modus 3). Fehlt sie in Modus 3, wird abgebrochen. */
  passphrase?: string | undefined;
  /**
   * Umgebung des Aufrufs (für die SBOM-Hash-Auflösung via `AUDITWALL_SBOM_FILE`).
   * Default: `process.env`.
   */
  env?: NodeJS.ProcessEnv;
  /** Hash der Hook-Konfiguration — nur beim ÖFFNEN einer neuen Session gesetzt. */
  hookConfigHash?: string | null;
  /** Repo-Hash zum Sessionstart — nur beim ÖFFNEN einer neuen Session gesetzt. */
  repoHash?: string | null;
  /** Vorgegebene Event-ID (sonst frisch erzeugt). */
  eventId?: string;
  /** Anreicherung nach dem Öffnen der Session, vor der Redaktion. */
  enrich?: EnrichCallback;
}

/** Ergebnis von {@link ingestRawEvent}. */
export interface IngestResult {
  store: SessionStore;
  sessionDir: string;
  event: AuditEvent;
  /** true, wenn in diesem Aufruf eine neue Session angelegt wurde. */
  openedNew: boolean;
  /** Alle Redaktionsfunde dieses Events. */
  findings: RedactionFinding[];
  /** Pfad des verschlüsselten Rohdaten-Blobs (Modus 3), sonst null. */
  rawVaultPathWritten: string | null;
  /** true, wenn `session.end` die Session finalisiert hat. */
  finalized: boolean;
}

/** Zu redigierende Inhaltsfelder eines Rohevents (Metadaten bleiben außen vor). */
interface ContentBundle {
  tool_input?: JsonValue;
  tool_response?: JsonValue;
  prompt_text?: string;
  message_text?: string;
  /** Vom Agenten AUSGEGEBENES Reasoning (Modell-Ausgabe) — wird wie jeder Inhalt redigiert. */
  reasoning_text?: string;
}

function buildContentBundle(raw: RawIngestEvent): ContentBundle {
  const bundle: ContentBundle = {};
  if (raw.tool !== undefined) {
    bundle.tool_input = raw.tool.input ?? {};
    bundle.tool_response = raw.tool.response ?? {};
  }
  if (raw.prompt_text !== undefined) bundle.prompt_text = raw.prompt_text;
  if (raw.message_text !== undefined) bundle.message_text = raw.message_text;
  if (raw.reasoning_text !== undefined) bundle.reasoning_text = raw.reasoning_text;
  return bundle;
}

function stringAt(wert: unknown, feld: string): string | undefined {
  if (typeof wert !== 'object' || wert === null || Array.isArray(wert)) {
    return undefined;
  }
  const eintrag = (wert as Record<string, unknown>)[feld];
  return typeof eintrag === 'string' ? eintrag : undefined;
}

function numberAt(wert: unknown, feld: string): number | undefined {
  if (typeof wert !== 'object' || wert === null || Array.isArray(wert)) {
    return undefined;
  }
  const eintrag = (wert as Record<string, unknown>)[feld];
  return typeof eintrag === 'number' && Number.isFinite(eintrag) ? eintrag : undefined;
}

/** Baut die Explainer-Eingabe ausschließlich aus REDIGIERTEN Belegen. */
function buildExplainInput(
  raw: RawIngestEvent,
  toolInputRedacted: JsonValue | undefined,
  toolResponseRedacted: JsonValue | undefined,
): ExplainInput {
  const input: ExplainInput = { event_type: raw.event_type };
  if (raw.start_source !== undefined) input.start_source = raw.start_source;
  if (raw.tool !== undefined) {
    input.tool_name = raw.tool.name;
    const command = toolCommand(raw.tool.name, toolInputRedacted);
    if (command !== undefined) input.command = command;
    const filePaths = toolFilePaths(raw.tool.name, toolInputRedacted);
    if (filePaths.length > 0) input.file_paths = filePaths;
  }

  const description = stringAt(toolInputRedacted, 'description');
  if (description !== undefined) input.description = description;

  const exitCode = numberAt(toolResponseRedacted, 'exit_code');
  if (exitCode !== undefined) input.exit_code = exitCode;
  const stdout =
    stringAt(toolResponseRedacted, 'stdout_preview') ?? stringAt(toolResponseRedacted, 'stdout');
  if (stdout !== undefined) input.stdout_preview = stdout;
  const stderr =
    stringAt(toolResponseRedacted, 'stderr_preview') ?? stringAt(toolResponseRedacted, 'stderr');
  if (stderr !== undefined) input.stderr_preview = stderr;

  if (raw.duration_ms !== undefined) input.duration_ms = raw.duration_ms;
  return input;
}

/** Muster, die nur auf den Zufallsgehalt einer Zeichenfolge schauen. */
const ENTROPIE_MUSTER: ReadonlySet<string> = new Set(['high-entropy', 'high-entropy-symbol']);

/** Form der Aufrufkennungen von Claude (`toolu_01ABC…`) und Codex (`call_AbC…`). */
const LESBARE_AUFRUFE = /^(?:toolu|call)_[A-Za-z0-9_]{8,80}$/;

/**
 * Kennung eines Werkzeugaufrufs für die Akte. Bekannte Formen bleiben lesbar, damit
 * sie sich in der Mitschrift des Agenten wiederfinden lassen. Alles andere wird
 * gehasht: Das verbindet die Ereignisse genauso und kann kein Geheimnis tragen.
 */
function aufrufKennung(kennung: string): string {
  if (LESBARE_AUFRUFE.test(kennung)) return kennung;
  return `ref_${createHash('sha256').update(kennung).digest('hex').slice(0, 24)}`;
}

/** Verweis auf die abgeschlossene Akte, an die eine Folgeakte anschließt. */
type Vorgaenger = NonNullable<NonNullable<AuditEventInput['start']>['continues']>;

interface SessionHandle {
  store: SessionStore;
  manifest: SessionManifest;
  openedNew: boolean;
  vorgaenger?: Vorgaenger;
}

/**
 * Findet die Akte zu einem Ereignis oder legt eine an.
 *
 * Agenten melden einen Sitzungsbeginn auch beim Fortsetzen und beim Verdichten des
 * Gesprächs. Die Session-ID bleibt dabei gleich, also läuft die offene Akte weiter.
 * Ist sie schon abgeschlossen, entsteht eine Folgeakte mit Verweis auf sie.
 */
function openOrResumeSession(raw: RawIngestEvent, options: IngestOptions): SessionHandle {
  return fortsetzen(raw, options) ?? withOpenLock(options.root, () => anlegen(raw, options));
}

/** Akten zur angefragten Session-ID, die älteste zuerst. */
function aktenZurSession(options: IngestOptions, sessionId: string): SessionSummary[] {
  const akten = listSessionsById(options.root, sessionId);
  return options.workspaceVorgegeben === true
    ? akten.filter((akte) => akte.workspace === options.workspace)
    : akten;
}

/** Die offene Akte, zu der das Ereignis gehört; `null`, wenn es keine gibt. */
function fortsetzen(raw: RawIngestEvent, options: IngestOptions): SessionHandle | null {
  const { root, workspace, requestedSessionId } = options;
  let offen: SessionSummary | null = null;
  if (requestedSessionId !== undefined) {
    offen =
      aktenZurSession(options, requestedSessionId)
        .filter((akte) => akte.manifest?.finalized_at === null)
        .at(-1) ?? null;
  } else if (raw.event_type !== 'session.start') {
    offen = findOpenSession(root, workspace);
  }
  if (offen === null || offen.manifest === null) return null;
  return {
    store: SessionStore.resumeSession(offen.sessionDir),
    manifest: offen.manifest,
    openedNew: false,
  };
}

/** Legt eine Akte an. Läuft unter der Sperre aus {@link withOpenLock}. */
function anlegen(raw: RawIngestEvent, options: IngestOptions): SessionHandle {
  // Ein gleichzeitiger Hook-Aufruf kann die Akte eben angelegt haben.
  const inzwischen = fortsetzen(raw, options);
  if (inzwischen !== null) return inzwischen;

  const { root, workspace, requestedSessionId, configMode, toolVersion, cwd } = options;
  const fruehere =
    requestedSessionId !== undefined
      ? aktenZurSession(options, requestedSessionId).at(-1)
      : undefined;
  let vorgaenger: Vorgaenger | undefined;
  if (fruehere !== undefined) {
    // Nachzügler-Schutz: An eine abgeschlossene Akte wird nichts angehängt, und ohne
    // gemeldeten Beginn entsteht auch keine zweite zur selben ID (Beweiswert!).
    if (raw.event_type !== 'session.start') {
      throw new CliError(
        `Die Session »${requestedSessionId}« ist bereits finalisiert. Das Nachzügler-Event ` +
          `(${raw.event_type}) wird nicht angenommen: Eine finalisierte Session ist ` +
          'abgeschlossen (Kettenabschluss mit session.end); weitere Events brauchen zuerst ' +
          'ein »session.start«, das eine Folgeakte anlegt.',
      );
    }
    const hash = readLastEventHash(fruehere.sessionDir);
    if (hash !== null) vorgaenger = { folder: fruehere.folderName, event_hash: hash };
  }

  const sessionId = requestedSessionId ?? ulid();
  const agent = {
    name: raw.agent?.name ?? 'unknown',
    version: raw.agent?.version ?? 'unknown',
    model: raw.agent?.model ?? 'unknown',
  };
  const startedAt =
    raw.event_type === 'session.start' && raw.observed_at !== undefined
      ? new Date(raw.observed_at)
      : new Date();
  const store = SessionStore.openSession({
    agent,
    sessionId,
    cwd: raw.cwd ?? cwd,
    workspace,
    root,
    startedAt,
    redactionMode: configMode,
    toolVersion,
    // Sekundärer Nachweis: SBOM-Hash beim Sessionstart auflösen
    // (AUDITWALL_SBOM_FILE-basiert; null, wenn keine SBOM auffindbar).
    sbomHash: resolveSbomHash({ env: options.env }),
    ...(options.hookConfigHash !== undefined ? { hookConfigHash: options.hookConfigHash } : {}),
    ...(options.repoHash !== undefined ? { repoHash: options.repoHash } : {}),
  });
  const manifest = loadSession(store.sessionDir).manifest;
  return {
    store,
    manifest,
    openedNew: true,
    ...(vorgaenger !== undefined ? { vorgaenger } : {}),
  };
}

/**
 * Verarbeitet EIN Rohevent vollständig (siehe Modulkopf) und liefert das
 * angehängte Event samt Session-Handle zurück. Wirft {@link CliError} bei
 * Bedienungs-/Konfigurationsfehlern (z. B. Modus 3 ohne Passphrase).
 */
export function ingestRawEvent(raw: RawIngestEvent, options: IngestOptions): IngestResult {
  const { store, manifest, openedNew, vorgaenger } = openOrResumeSession(raw, options);

  const eventId = options.eventId ?? newEventId();

  // Redaktionsmodus der SESSION (Manifest) gewinnt — er bleibt innerhalb
  // einer Session konsistent, auch wenn die globale Konfiguration wechselt.
  const sessionMode = manifest.redaction_mode;
  const redactorMode = REDACTOR_MODE[sessionMode];

  const findings: RedactionFinding[] = [];

  // Anreicherung (z. B. Git-Evidenz): Der Callback darf `raw` mutieren, kennt
  // Session-Ordner, Event-ID und Redaktionsmodus und läuft VOR der weiteren
  // Redaktion. Vom Callback gemeldete Funde werden mitprotokolliert. Fehler im
  // Callback gehören dem Aufrufer (der Hook-Runner kapselt seine Git-Evidenz
  // selbst fail-open).
  if (options.enrich !== undefined) {
    const extra = options.enrich({
      rawEvent: raw,
      sessionDir: store.sessionDir,
      eventId,
      redactionMode: sessionMode,
    });
    if (Array.isArray(extra)) {
      findings.push(...extra);
    }
  }

  const bundle = buildContentBundle(raw);
  const hatInhalte = Object.keys(bundle).length > 0;
  let redigiert: Record<string, unknown> = {};
  let rawVaultPathWritten: string | null = null;

  if (hatInhalte) {
    let passphrase: string | undefined;
    if (redactorMode === 'vollbeleg') {
      passphrase = options.passphrase;
      if (passphrase === undefined || passphrase === '') {
        throw new CliError(
          `Redaktionsmodus 3 (Vollbeleg) benötigt die Umgebungsvariable ${PASSPHRASE_ENV} ` +
            'mit einer lokalen Passphrase für den verschlüsselten Rohdaten-Vault. ' +
            'Ohne Passphrase werden keine Rohdaten erfasst.',
        );
      }
    }
    const ergebnis = applyRedactionMode(
      bundle,
      redactorMode,
      passphrase === undefined ? {} : { passphrase },
    );
    redigiert = ergebnis.redacted as Record<string, unknown>;
    findings.push(...ergebnis.findings);
    if (ergebnis.rawVault !== undefined) {
      rawVaultPathWritten = writeVaultBlob(store.sessionDir, eventId, ergebnis.rawVault);
    }
  }

  // risk.signals stammen ungefiltert aus dem ROH-Event und können Secrets
  // enthalten (z. B. „secret-in-output:AKIA…"). Sie werden deshalb IMMER
  // durch den Standard-Secret-Scan geführt, bevor sie in events.jsonl
  // gespeichert oder in session.md gerendert werden; Funde landen wie alle
  // anderen in redactions.jsonl.
  const rawRisk = raw.risk ?? { score: 0, level: 'none' as const, signals: [] };
  const signalsRedacted = rawRisk.signals.map((signal, index) => {
    const ergebnis = redactText(signal, 'standard');
    for (const fund of ergebnis.findings) {
      findings.push({ ...fund, location: `$.risk.signals[${index}]` });
    }
    return ergebnis.redacted;
  });

  const toolInputRedacted = redigiert['tool_input'] as JsonValue | undefined;
  const toolResponseRedacted = redigiert['tool_response'] as JsonValue | undefined;
  const explanation = explain(buildExplainInput(raw, toolInputRedacted, toolResponseRedacted));
  if (vorgaenger !== undefined) {
    explanation.summary += ` Diese Akte setzt die abgeschlossene Akte „${vorgaenger.folder}“ fort.`;
    explanation.basis.push('start.continues');
  }

  // Freiformatige Metadatenfelder (git.branch, git.head_*, turn_id, agent.model/
  // version, Pfadfelder) durchlaufen NICHT das Inhalts-Bundle, könnten aber
  // ebenfalls Secrets tragen (z. B. ein Token in einem Branchnamen). Sie werden
  // deshalb IMMER durch den Standard-Secret-Scan geführt, bevor sie in
  // events.jsonl (Teil der Hash-Kette und des Audit-Packs) landen. Echte
  // Git-Hashes/Pfade/Branchnamen sind keine Secrets und bleiben unverändert.
  const metaFinding = (wert: string | undefined, location: string): string | undefined => {
    if (wert === undefined) return undefined;
    const ergebnis = redactText(wert, 'standard');
    for (const fund of ergebnis.findings) {
      findings.push({ ...fund, location });
    }
    return ergebnis.redacted;
  };

  // Pfade nennt der Agent selbst, und als Beleg müssen sie lesbar bleiben. Lange
  // Ordnernamen sehen für den Entropie-Detektor aber wie ein Geheimnis aus: Der Pfad
  // zur Mitschrift ging deshalb bei jedem Ereignis verloren und zählte als Fund.
  // Bekannte Schlüsselformate werden in Pfaden weiter redigiert.
  const pfadFinding = (wert: string | undefined, location: string): string | undefined => {
    if (wert === undefined) return undefined;
    const nurEntropie = redactText(wert, 'standard').findings.every((fund) =>
      ENTROPIE_MUSTER.has(fund.pattern_id),
    );
    return nurEntropie ? wert : metaFinding(wert, location);
  };

  const observedAt = raw.observed_at ?? new Date().toISOString();
  const agent = {
    name: raw.agent?.name ?? manifest.session.agent.name,
    version: metaFinding(raw.agent?.version, '$.agent.version') ?? manifest.session.agent.version,
    model: metaFinding(raw.agent?.model, '$.agent.model') ?? manifest.session.agent.model,
  };
  const turnIdRedacted = metaFinding(raw.turn_id, '$.session.turn_id');
  const transcriptPathRedacted = pfadFinding(raw.transcript_path, '$.session.transcript_path');
  const cwdRedacted = pfadFinding(raw.cwd, '$.session.cwd') ?? manifest.session.cwd;
  const gitRedacted =
    raw.git !== undefined
      ? {
          repo_root: pfadFinding(raw.git.repo_root, '$.git.repo_root') ?? '',
          branch: metaFinding(raw.git.branch, '$.git.branch') ?? '',
          head_before: metaFinding(raw.git.head_before, '$.git.head_before') ?? '',
          head_after: metaFinding(raw.git.head_after, '$.git.head_after') ?? '',
          // diff_ref ist ein auditor-GENERIERTER Evidenz-Pfad
          // (`evidence/diffs/<event_id>.diff`) und KEIN Nutzerinhalt. Er wird
          // NICHT durch den Secret-Scan geführt: die enthaltene ULID
          // sähe sonst wie ein High-Entropy-Secret aus und würde die
          // Referenz auf die Evidenz-Datei zerstören.
          diff_ref: raw.git.diff_ref ?? '',
          ...(raw.git.compared_to !== undefined ? { compared_to: raw.git.compared_to } : {}),
          ...(raw.git.files !== undefined
            ? {
                files: raw.git.files.map((datei, index) => ({
                  ...datei,
                  path: pfadFinding(datei.path, `$.git.files[${index}].path`) ?? '',
                })),
              }
            : {}),
          ...(raw.git.files_total !== undefined ? { files_total: raw.git.files_total } : {}),
        }
      : undefined;

  const eventInput: AuditEventInput = {
    schema_version: SCHEMA_VERSION,
    event_id: eventId,
    event_type: raw.event_type,
    agent,
    session: {
      session_id: store.sessionId,
      cwd: cwdRedacted,
      ...(turnIdRedacted !== undefined ? { turn_id: turnIdRedacted } : {}),
      ...(transcriptPathRedacted !== undefined ? { transcript_path: transcriptPathRedacted } : {}),
    },
    time: {
      observed_at: observedAt,
      ...(raw.duration_ms !== undefined ? { duration_ms: raw.duration_ms } : {}),
    },
    ...(raw.tool !== undefined
      ? {
          tool: {
            name: raw.tool.name,
            ...(raw.tool.use_id !== undefined ? { use_id: aufrufKennung(raw.tool.use_id) } : {}),
            input_redacted: toolInputRedacted ?? {},
            response_redacted: toolResponseRedacted ?? {},
          },
        }
      : {}),
    ...(typeof redigiert['prompt_text'] === 'string'
      ? { prompt: { text_redacted: redigiert['prompt_text'] } }
      : {}),
    ...(typeof redigiert['message_text'] === 'string'
      ? { message: { text_redacted: redigiert['message_text'] } }
      : {}),
    // Vom Agenten AUSGEGEBENES Reasoning (Modell-Ausgabe): der bereits REDIGIERTE
    // Text landet im eigenen reasoning-Block. Rohtext wird nie gespeichert.
    ...(typeof redigiert['reasoning_text'] === 'string'
      ? { reasoning: { text_redacted: redigiert['reasoning_text'] } }
      : {}),
    ...(gitRedacted !== undefined ? { git: gitRedacted } : {}),
    ...(raw.start_source !== undefined || vorgaenger !== undefined
      ? {
          start: {
            ...(raw.start_source !== undefined ? { source: raw.start_source } : {}),
            ...(vorgaenger !== undefined ? { continues: vorgaenger } : {}),
          },
        }
      : {}),
    risk: { score: rawRisk.score, level: rawRisk.level, signals: signalsRedacted },
    explanation,
  };

  const event = store.appendEvent(eventInput);

  // Redaktionsfunde protokollieren: redactions.jsonl + redaction.applied-Event
  // + Redaktionsbericht unter evidence/redaction-reports/ (nie das Secret selbst).
  if (findings.length > 0) {
    const redaktionsZeit = new Date().toISOString();
    const eintraege = buildRedactionEntries(findings, event.event_id, redaktionsZeit);
    const zeilen = eintraege.map((eintrag) => `${JSON.stringify(eintrag)}\n`).join('');
    appendDateiSicher(path.join(store.sessionDir, SESSION_FILES.redactions), zeilen);
    writeRedactionReport(store.sessionDir, eintraege, `redaktionsbericht-${event.event_id}.md`);

    const musterIds = [...new Set(findings.map((fund) => fund.pattern_id))];
    store.appendEvent({
      schema_version: SCHEMA_VERSION,
      event_id: newEventId(),
      event_type: 'redaction.applied',
      agent,
      session: { session_id: store.sessionId, cwd: cwdRedacted },
      time: { observed_at: redaktionsZeit },
      risk: {
        score: 1,
        level: 'low',
        signals: musterIds.map((id) => `secret-fund:${id}`),
      },
      explanation: {
        summary:
          `Der Secret-Scanner hat ${findings.length} Fundstelle(n) redigiert ` +
          `(Muster: ${musterIds.join(', ')}). Rohwerte wurden nicht im Klartext gespeichert.`,
        basis: ['event_type'],
      },
    });
  }

  // Der Abschluss schreibt auch session.md, bis dahin entsteht sie nur auf Abruf.
  let finalisiert = false;
  if (raw.event_type === 'session.end') {
    store.finalizeSession({ endedAt: new Date(observedAt) });
    finalisiert = true;
  }

  return {
    store,
    sessionDir: store.sessionDir,
    event,
    openedNew,
    findings,
    rawVaultPathWritten,
    finalized: finalisiert,
  };
}
