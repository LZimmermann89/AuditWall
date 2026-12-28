/**
 * `auditwall hook`: Runner für die Command-Hooks von Claude Code, Codex und Gemini CLI.
 *
 * Ablauf:
 *   1. Hook-JSON von stdin lesen.
 *   2. In ein normalisiertes Rohevent übersetzen (Adapter-Paket des Agenten).
 *   3. Vor einem Werkzeugaufruf die Policy Engine auswerten; bei `block`/`ask` die
 *      Antwort im Format des Agenten auf stdout schreiben (`antwortFuer`).
 *   4. IMMER das Event über die gemeinsame Ingest-Pipeline protokollieren
 *      (Redaction, Hash-Kette, session.md) — inklusive `policy.decision`-Event
 *      und Zeile in `policy-decisions.jsonl`.
 *   5. Nach `tool.post` (Write/Edit/Bash …) Git-Evidenz erfassen.
 *
 * FAIL-OPEN (AuditWall darf die Session nie zerstören):
 *   - stdout ist AUSSCHLIESSLICH der Entscheidungskanal an den Agenten. Diagnosen
 *     gehen immer auf stderr, niemals auf stdout.
 *   - Scheitert die Protokollierung, wird der Fehler auf stderr gemeldet und
 *     der Prozess beendet sich mit Exit 0 OHNE Blockade — nur eine bewusste
 *     Policy-Entscheidung (`deny`/`ask`) blockiert.
 */

import { existsSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';

import {
  SCHEMA_VERSION,
  SESSION_FILES,
  SessionStore,
  appendDateiSicher,
  ensureConfig,
  newEventId,
  parseMcpToolName,
  resolveAuditRoot,
  toolCommand,
  toolFilePaths,
  toolSearchPatterns,
  toolWorkingDir,
  type AuditEvent,
  type JsonValue,
} from '@auditwall/audit-store';
import {
  computeHookConfigHash,
  normalizeClaudeEvent,
  serializeHookDecision,
  type NormalizedRawEvent,
} from '@auditwall/claude-adapter';
import {
  normalizeCodexEvent,
  serializeCodexDecision,
  type CodexNormalizedRawEvent,
} from '@auditwall/codex-adapter';
import {
  normalizeGeminiEvent,
  serializeGeminiDecision,
  type GeminiNormalizedRawEvent,
} from '@auditwall/gemini-cli-adapter';
import {
  evaluate,
  loadResolvedPolicy,
  policyConfigPath,
  type PolicyDecision,
  type PolicyInput,
  type PolicyRule,
  type SecretHit,
} from '@auditwall/policy-engine';
import { redactText, type RedactionFinding } from '@auditwall/redactor';

import type { ParsedArgs } from '../args.js';
import type { CliContext } from '../context.js';
import { captureGitEvidence, currentHead, needsGitEvidence } from '../git-evidence.js';
import { holeVorstand, merkeVorstand } from '../git-snapshot.js';
import { HOOK_AGENTEN } from './install.js';
import {
  PASSPHRASE_ENV,
  ingestRawEvent,
  recordDroppedEvent,
  sanitizeWorkspace,
} from '../ingest-core.js';
import { cliMeta } from '../meta.js';
import { parseRawIngestEvent, type RawIngestEvent } from '../raw-event.js';
import { extractLatestClaudeReasoning } from '../reasoning-extract.js';
import {
  claudeRecordingStatus,
  claudeSettingsFiles,
  fehlendeEreignisse,
  type RecordingStatus,
} from '../recording-status.js';
import { findOpenSessionById } from '../session-lookup.js';

/**
 * Normalisiertes Rohevent, wie es EINER der Adapter liefert. Claude-, Codex- und
 * Gemini-Rohevent sind strukturgleich (Schema 0.1.0); einziger inhaltlicher
 * Unterschied ist `agent.name` (`claude-code` / `codex` / `gemini-cli`). Der
 * Hook-Runner behandelt alle drei über DIESELBE Ingest-Pipeline — die Beweislogik
 * wird vollständig wiederverwendet.
 */
type IncomingRawEvent = NormalizedRawEvent | CodexNormalizedRawEvent | GeminiNormalizedRawEvent;

/**
 * Adapter, für den der Hook-Runner ein Event verarbeitet. Claude ist der Default;
 * `--codex`/`--gemini` sind die autoritativen, verlässlichen Signale (die jeweiligen
 * Installer tragen sie ins Hook-Kommando ein). Es wird KEINE heuristische
 * Payload-Erkennung genutzt, die ein Event fälschlich einem anderen Agenten
 * zuordnen könnte.
 */
export type AdapterKind = 'claude' | 'codex' | 'gemini';

/**
 * Ermittelt den Adapter aus den Hook-Flags. Reine Hilfsfunktion (kein I/O,
 * testbar). Claude bleibt der Default; `--gemini`/`--codex` haben Vorrang. Sind
 * (fehlkonfiguriert) beide gesetzt, gewinnt `--gemini` deterministisch — keiner
 * der Installer trägt jemals beide Flags ein.
 */
export function waehleAdapterKind(args: ParsedArgs): AdapterKind {
  if (args.flags.has('gemini')) return 'gemini';
  if (args.flags.has('codex')) return 'codex';
  return 'claude';
}

/** Antwort an den Agenten vor der Ausführung eines Werkzeugs. */
interface HookAntwort {
  /** Text für stdout im Format des Agenten. */
  text: string;
  /** Hält die Antwort den Aufruf an, bis jemand entscheidet, oder verhindert sie ihn? */
  bindend: boolean;
}

/**
 * Übersetzt Sperre und Rückfrage in das Format des Agenten. Codex kennt keine
 * Rückfrage: Dort bleibt nur eine Warnung, und der Aufruf läuft nach den eigenen
 * Freigaberegeln von Codex weiter.
 */
function antwortFuer(kind: AdapterKind, art: 'deny' | 'ask', grund: string): HookAntwort {
  if (kind === 'gemini') return { text: serializeGeminiDecision(art, grund), bindend: true };
  if (kind === 'claude') return { text: serializeHookDecision(art, grund), bindend: true };
  if (art === 'deny') return { text: serializeCodexDecision('deny', grund), bindend: true };
  const warnung = `${grund} Codex kann hier nicht nachfragen; es gelten seine eigenen Freigaberegeln.`;
  return { text: serializeCodexDecision('warn', warnung), bindend: false };
}

/**
 * Antwort, wenn AuditWall einen Aufruf nicht prüfen konnte. Ungeprüft läuft er nicht:
 * Wer nachfragen kann, fragt nach, Codex sperrt.
 */
function antwortOhnePruefung(kind: AdapterKind, grund: string): HookAntwort {
  return kind === 'codex'
    ? antwortFuer(kind, 'deny', `${grund} Bitte kürzer oder einfacher schreiben.`)
    : antwortFuer(kind, 'ask', `${grund} Bitte manuell prüfen und freigeben.`);
}

/** Rückfragen, die nur gestellt werden, weil das Kommando nicht ganz lesbar war. */
const UNVOLLSTAENDIG_GEPRUEFT = new Set([
  'ask-command-input-truncated',
  'ask-command-analysis-truncated',
]);

/**
 * Bei Codex würde aus einer solchen Rückfrage nur eine Warnung. Dann genügte Fülltext vor
 * einem Kommando, um jede Sperre zu umgehen; deshalb wird dort gesperrt.
 */
function entscheidungFuer(kind: AdapterKind, decision: PolicyDecision): PolicyDecision {
  if (kind !== 'codex' || decision.aktion !== 'ask') return decision;
  const ungeprueft = decision.matched_rules.find((r) => UNVOLLSTAENDIG_GEPRUEFT.has(r.id));
  if (ungeprueft === undefined) return decision;
  return {
    ...decision,
    aktion: 'block',
    reason_for_agent:
      'Blockiert durch AuditWall-Policy: Das Kommando ließ sich nicht vollständig prüfen. ' +
      `Bitte kürzer oder einfacher schreiben. [Regel ${ungeprueft.id}]`,
  };
}

/**
 * Best-effort-Roh-Event-Name VOR der Normalisierung/Kappung. Der Discriminator ist
 * bei allen drei Adaptern primär `hook_event_name`; NUR Codex kennt versionsabhängig
 * die Aliasse `event`/`event_name`. Claude und Gemini nutzen ausschließlich
 * `hook_event_name` (Gemini-Discriminator laut reference.md eindeutig, kein Alias).
 */
function rawEventNameForAdapter(kind: AdapterKind, payload: unknown): string | undefined {
  const primary = rawStringField(payload, 'hook_event_name');
  if (primary !== undefined) return primary;
  if (kind === 'codex') {
    return rawStringField(payload, 'event') ?? rawStringField(payload, 'event_name');
  }
  return undefined;
}

/**
 * Vereinheitlichtes Ergebnis der Adapter-Normalisierung (Rohevent oder ignoriert).
 *
 * `originHookName` trägt den URSPRÜNGLICHEN Roh-Hooknamen (z. B. Claudes
 * `MessageDisplay` / `Stop`) bis zum Aufrufer durch. Der normalisierte
 * `event_type` verliert diese Herkunft (mehrere Roh-Events mappen auf denselben
 * `event_type`, z. B. `MessageDisplay` UND `Stop` → `assistant.message`); für die
 * turn-genaue, EINMALIGE Reasoning-Erfassung (nur bei `Stop`) muss der Ursprung
 * aber unterscheidbar bleiben. Nur der Claude-Zweig setzt das Feld — für
 * Codex/Gemini wird kein Reasoning erfasst, es bleibt daher `undefined`.
 */
type AdapterNormalizeResult =
  { kind: 'ignored' } | { kind: 'event'; event: IncomingRawEvent; originHookName?: string };

/**
 * Dispatcht die Normalisierung auf den passenden Adapter. Claude bleibt Default;
 * `--codex`/`--gemini` wählen ihren Normalizer. Die konkreten Adapter-Ergebnisse
 * (mit adapter-spezifischen Zusatzfeldern) werden auf die gemeinsame Form reduziert.
 */
function normalizeForAdapter(kind: AdapterKind, payload: unknown): AdapterNormalizeResult {
  if (kind === 'gemini') {
    const normalized = normalizeGeminiEvent(payload);
    return normalized.kind === 'ignored'
      ? { kind: 'ignored' }
      : { kind: 'event', event: normalized.event };
  }
  if (kind === 'codex') {
    const normalized = normalizeCodexEvent(payload);
    return normalized.kind === 'ignored'
      ? { kind: 'ignored' }
      : { kind: 'event', event: normalized.event };
  }
  const normalized = normalizeClaudeEvent(payload);
  return normalized.kind === 'ignored'
    ? { kind: 'ignored' }
    : { kind: 'event', event: normalized.event, originHookName: normalized.claudeEvent };
}

/**
 * Best-effort-Hash der installierten Hook-Konfiguration aus der zum Adapter
 * passenden Quelle: `.claude/settings.json`, `.codex/hooks.json` bzw.
 * `.gemini/settings.json`. Wird als sekundärer Nachweis nur beim Öffnen einer
 * Session (session.start) geführt.
 */
function readAdapterHookConfigHash(
  kind: AdapterKind,
  env: NodeJS.ProcessEnv,
  cwd: string,
): string | null {
  const agent = HOOK_AGENTEN.find((eintrag) => eintrag.ziel === kind);
  if (agent === undefined) return null;
  const dateien =
    kind === 'claude'
      ? claudeSettingsFiles(env, cwd).map((datei) => datei.pfad)
      : [cwd !== '' ? agent.projektdatei(cwd) : null, agent.nutzerdatei(env)];
  return ersterHookConfigHash(
    dateien.filter((datei) => datei !== null),
    agent.hash,
  );
}

/** Workspace aus dem Arbeitsverzeichnis ableiten (Ordnername), sonst Fallback. */
function deriveWorkspace(cwd: string | undefined, fallback: string): string {
  if (cwd === undefined || cwd.trim() === '') {
    return sanitizeWorkspace(fallback);
  }
  const base = path.basename(cwd.replace(/[/\\]+$/, ''));
  return sanitizeWorkspace(base === '' ? fallback : base);
}

function asRecord(value: JsonValue | undefined): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/**
 * Dateien und Ordner, auf die ein Aufruf zugreift. Suchmuster zählen mit, denn sie
 * bestimmen, welche Dateien eine Suche liest (`*.pem`, `.env*`).
 */
function collectFilePaths(tool: NonNullable<IncomingRawEvent['tool']>): string[] {
  const { ordner, muster } = toolSearchPatterns(tool.input);
  return [
    ...toolFilePaths(tool.name, tool.input),
    ...muster.map((teil) => path.join(ordner, teil)),
  ];
}

/** Secret-Detektor für die Policy Engine (volle Redactor-Muster als Callback). */
function redactorSecretDetector(text: string): readonly SecretHit[] {
  return redactText(text, 'standard').findings.map((fund) => ({
    pattern_id: fund.pattern_id,
    severity: fund.severity,
  }));
}

/**
 * Obergrenze pro String-Feld auf dem Hook-Pfad. Angreiferkontrollierte
 * Tool-Payloads (riesige Bash-Argumente, MB-große Ausgaben, große Write-
 * Inhalte) würden sonst Policy- UND Redaktions-Scan minutenlang beschäftigen
 * (ReDoS-nahe Kosten, siehe Fork-Bomb-Muster) und im Extremfall die
 * Session einfrieren. Wir kappen jedes String-Feld VOR Policy und Logging und
 * vermerken die Kürzung.
 *
 * Sicherheitshinweis: Wird dabei das Bash-`command` oder ein Dateipfad gekürzt,
 * sieht die Policy den abgeschnittenen Rest nicht mehr. Damit das KEIN stiller
 * Durchlass wird (>32 KB Padding vor `rm -rf /` bzw. vor einem ../-Ausbruch),
 * wird die Kürzung als `input_truncated` an die Policy gereicht, die dann
 * fail-CLOSED zu `ask` eskaliert (Regel `ask-command-input-truncated`).
 */
export const HOOK_MAX_FIELD_CHARS = 32_768;

/**
 * Maximale Verschachtelungstiefe, bis zu der {@link capJsonValue} in ein
 * angreiferkontrolliertes tool_input/tool_response absteigt. Ein tief (z. B.
 * 200000-fach) verschachteltes JSON-Objekt/Array würde eine unbegrenzte
 * Rekursion sonst mit `RangeError` (Stapelüberlauf) abstürzen lassen — VOR dem
 * Logging, sodass das Event spurlos verschwände (kein Lücken-Marker, verify
 * meldete fälschlich „GÜLTIG"). Ab dieser Tiefe wird nicht weiter abgestiegen;
 * der Rest wird durch einen Platzhalter ersetzt und als `truncated` vermerkt →
 * fail-CLOSED (bei tool.pre eskaliert die Policy zu `ask`). Der Wert liegt weit
 * unter der V8-Stapelgrenze und über der Tiefe realer Tool-Payloads.
 */
export const HOOK_MAX_JSON_DEPTH = 100;

/** Zustand der Tiefenkappung: wurde ein zu tief verschachtelter Ast gekürzt? */
interface CapState {
  truncated: boolean;
}

/** Kürzt einen überlangen String und vermerkt die Kürzung ehrlich. */
function capText(text: string): string {
  if (text.length <= HOOK_MAX_FIELD_CHARS) return text;
  const entfernt = text.length - HOOK_MAX_FIELD_CHARS;
  return `${text.slice(0, HOOK_MAX_FIELD_CHARS)}\n[gekürzt für Audit-Scan: ${entfernt} Zeichen entfernt]`;
}

/**
 * Kappt rekursiv alle String-Werte eines JSON-Werts (für tool_input/response)
 * UND begrenzt die Verschachtelungstiefe (Stapelschutz, siehe
 * {@link HOOK_MAX_JSON_DEPTH}). Ein zu tief verschachtelter Ast wird durch einen
 * Platzhalter ersetzt und in `state.truncated` vermerkt (fail-CLOSED).
 */
function capJsonValue(value: JsonValue, depth: number, state: CapState): JsonValue {
  if (typeof value === 'string') return capText(value);
  if (depth >= HOOK_MAX_JSON_DEPTH) {
    // Zu tief verschachtelt: NICHT weiter absteigen (kein Stapelüberlauf).
    state.truncated = true;
    return '[gekürzt für Audit-Scan: Struktur zu tief verschachtelt]';
  }
  if (Array.isArray(value)) return value.map((v) => capJsonValue(v, depth + 1, state));
  if (typeof value === 'object' && value !== null) {
    const out: Record<string, JsonValue> = {};
    for (const [k, v] of Object.entries(value)) out[k] = capJsonValue(v, depth + 1, state);
    return out;
  }
  return value;
}

/** So viele Pfade eines Aufrufs wertet die Policy aus; mehr gilt als unvollständig geprüft. */
export const HOOK_MAX_PATHS = 1_000;

/** Was die Policy über die Eingabe eines Aufrufs wissen muss, vor dem Kappen bestimmt. */
interface GepruefteEingabe {
  pfade: readonly string[];
  /** Kommando oder Pfade sind zu lang, um sie ganz auszuwerten. */
  gekuerzt: boolean;
}

/**
 * Bestimmt Pfade und Überlänge an der ungekürzten Eingabe. Ein überlanges Kommando oder
 * ein überlanger Pfad führt fail-CLOSED zur Rückfrage, sonst umginge Fülltext die
 * Sperren. Ein großer Patch ist davon nicht betroffen: Seine Dateien sind hier schon
 * vollständig bekannt.
 */
function pruefeEingabe(tool: IncomingRawEvent['tool']): GepruefteEingabe {
  if (tool === undefined) return { pfade: [], gekuerzt: false };
  const alle = collectFilePaths(tool);
  const zuLang = (text: string): boolean => text.length > HOOK_MAX_FIELD_CHARS;
  return {
    pfade: alle.slice(0, HOOK_MAX_PATHS).filter((pfad) => !zuLang(pfad)),
    gekuerzt:
      zuLang(toolCommand(tool.name, tool.input) ?? '') ||
      alle.length > HOOK_MAX_PATHS ||
      alle.some(zuLang),
  };
}

/**
 * Kappt die (angreiferkontrollierten) Inhaltsfelder eines normalisierten
 * Events IN PLACE, bevor Policy-Auswertung und Logging darauf zugreifen.
 *
 * WICHTIG: Den abgeschnittenen Rest sieht die Policy nicht mehr. {@link pruefeEingabe}
 * stellt das deshalb VOR dem Kappen fest, und {@link buildPolicyInput} setzt
 * `input_truncated` → die Policy eskaliert fail-CLOSED zu `ask`.
 */
function capNormalizedEvent(event: IncomingRawEvent, state: CapState): void {
  if (event.tool !== undefined) {
    if (event.tool.input !== undefined) event.tool.input = capJsonValue(event.tool.input, 0, state);
    if (event.tool.response !== undefined) {
      event.tool.response = capJsonValue(event.tool.response, 0, state);
    }
  }
  if (event.prompt !== undefined) event.prompt = capText(event.prompt);
  if (event.message !== undefined) event.message = capText(event.message);
}

/** Liest ein String-Feld aus dem ROH-Hook-Payload (vor der Normalisierung). */
function rawStringField(payload: unknown, feld: string): string | undefined {
  if (typeof payload === 'object' && payload !== null && !Array.isArray(payload)) {
    const wert = (payload as Record<string, unknown>)[feld];
    if (typeof wert === 'string' && wert.trim() !== '') return wert;
  }
  return undefined;
}

/** Sammelt einen Text aus der Tool-Antwort (stdout/stderr/…) für Output-Regeln. */
function extractToolOutput(response: JsonValue | undefined): string | undefined {
  if (response === undefined) return undefined;
  if (typeof response === 'string') return response;
  const record = asRecord(response);
  if (record === undefined) return undefined;
  const teile: string[] = [];
  for (const feld of [
    'stdout',
    'stderr',
    'output',
    'stdout_preview',
    'stderr_preview',
    'content',
    'result',
  ] as const) {
    const wert = record[feld];
    if (typeof wert === 'string' && wert !== '') teile.push(wert);
  }
  if (teile.length > 0) return teile.join('\n');
  try {
    return JSON.stringify(response);
  } catch {
    return undefined;
  }
}

/** Ablageordner der Akten, zusätzlich ohne Symlinks (macOS: `/tmp` ist `/private/tmp`). */
function auditOrdner(env: NodeJS.ProcessEnv): string[] {
  const root = resolveAuditRoot(env);
  try {
    return [...new Set([root, realpathSync(root)])];
  } catch {
    // Der Ordner entsteht erst mit dem ersten Ereignis.
    return [root];
  }
}

/**
 * Baut die Policy-Eingabe aus einem normalisierten Event. Für `tool.pre` sind
 * Kommando/Pfade relevant, für `tool.post`/`tool.error` zusätzlich der
 * Tool-Output (Output-Regeln) und der MCP-Server, soweit der Werkzeugname ihn
 * nennt. Transport, URL und Rechte des Servers liefert kein Agent mit.
 */
function buildPolicyInput(
  event: IncomingRawEvent,
  ctx: CliContext,
  eingabe: GepruefteEingabe,
): PolicyInput {
  const projekt = event.cwd ?? ctx.cwd;
  const name = event.tool?.name ?? '';
  const command = toolCommand(name, event.tool?.input);
  const ordner = toolWorkingDir(name, event.tool?.input);
  const toolOutput = extractToolOutput(event.tool?.response);
  const mcpServer = parseMcpToolName(name)?.server;
  return {
    tool_name: name,
    ...(command !== undefined ? { command } : {}),
    ...(eingabe.gekuerzt ? { input_truncated: true } : {}),
    ...(eingabe.pfade.length > 0 ? { file_paths: [...eingabe.pfade] } : {}),
    ...(toolOutput !== undefined ? { tool_output: toolOutput } : {}),
    ...(mcpServer !== undefined ? { mcp_server: { name: mcpServer } } : {}),
    workspace_root: projekt,
    cwd: ordner !== undefined ? path.resolve(projekt, ordner) : projekt,
    audit_roots: auditOrdner(ctx.env),
    secret_detector: redactorSecretDetector,
  };
}

/**
 * Regelsatz eines Hook-Laufs. `regelwerk` steht in jeder Zeile von
 * `policy-decisions.jsonl` und sagt, wonach entschieden wurde.
 */
interface GeladeneRegeln {
  /** `undefined` heißt: die eingebauten Standardregeln. */
  regeln?: readonly PolicyRule[];
  regelwerk: 'standard' | 'policy.json' | 'standard-weil-policy.json-unlesbar';
  /** Gehen nur nach stderr, denn sie nennen Pfade und eigene Muster. */
  hinweise: readonly string[];
}

/**
 * Lädt die Standardregeln samt den Einstellungen aus `policy.json`. Eine
 * unlesbare Datei darf den Schutz nicht abschalten: Dann gelten die
 * Standardregeln, und Meldung wie Akte sagen es.
 */
function ladeRegeln(root: string): GeladeneRegeln {
  try {
    if (!existsSync(policyConfigPath(root))) return { regelwerk: 'standard', hinweise: [] };
    const { rules, warnings } = loadResolvedPolicy(root);
    return { regeln: rules, regelwerk: 'policy.json', hinweise: warnings };
  } catch (fehler) {
    return {
      regelwerk: 'standard-weil-policy.json-unlesbar',
      hinweise: [`${fehlerText(fehler)} Es gelten die Standardregeln.`],
    };
  }
}

/** Wertet eine Aktion gegen den geladenen Regelsatz aus. */
function werteAus(input: PolicyInput, geladen: GeladeneRegeln): PolicyDecision {
  return evaluate(input, geladen.regeln !== undefined ? { rules: geladen.regeln } : {});
}

/** Antwort zu einer Entscheidung; `null`, wenn der Aufruf ungehindert laufen darf. */
function antwortAuf(kind: AdapterKind, decision: PolicyDecision): HookAntwort | null {
  if (decision.aktion === 'block') return antwortFuer(kind, 'deny', decision.reason_for_agent);
  if (decision.aktion === 'ask') return antwortFuer(kind, 'ask', decision.reason_for_agent);
  return null;
}

/**
 * Hash der ersten Datei, in der AuditWall-Hooks stehen. Eine Projektdatei ohne
 * sie verdeckt die Installation beim Nutzer also nicht. Gibt es Dateien, aber
 * nirgends einen Hook, ist es der Hash der leeren Konfiguration.
 */
function ersterHookConfigHash(
  pfade: readonly string[],
  hash: (inhalt: unknown) => string,
): string | null {
  const leer = hash({});
  let ergebnis: string | null = null;
  for (const pfad of pfade) {
    try {
      const wert = hash(JSON.parse(readFileSync(pfad, 'utf8')));
      if (wert !== leer) return wert;
      ergebnis = leer;
    } catch {
      // Datei fehlt oder ist kaputt: die nächste versuchen.
    }
  }
  return ergebnis;
}

/** Hängt die `policy.decision`-Zeile an `policy-decisions.jsonl` an (redigiert). */
function appendPolicyDecisionLine(
  sessionDir: string,
  toolEventId: string,
  observedAt: string,
  input: PolicyInput,
  decision: PolicyDecision,
  geladen: GeladeneRegeln | undefined,
): void {
  const commandRedacted =
    input.command !== undefined ? redactText(input.command, 'standard').redacted : undefined;
  const zeile = {
    event_id: toolEventId,
    observed_at: observedAt,
    tool_name: input.tool_name,
    ...(commandRedacted !== undefined ? { command_redacted: commandRedacted } : {}),
    aktion: decision.aktion,
    matched_rules: decision.matched_rules.map((r) => ({
      id: r.id,
      aktion: r.aktion,
      kategorie: r.kategorie,
    })),
    risk: decision.risk,
    reason: decision.reason_for_agent,
    ...(geladen !== undefined ? { regelwerk: geladen.regelwerk } : {}),
  };
  appendDateiSicher(
    path.join(sessionDir, SESSION_FILES.policyDecisions),
    `${JSON.stringify(zeile)}\n`,
  );
}

/** Quellen, deren Änderung die Hooks betreffen kann (nicht: Skills und Befehle). */
const EINSTELLUNGSQUELLEN = new Set([
  'user_settings',
  'project_settings',
  'local_settings',
  'policy_settings',
]);

/** Was an der Aufzeichnung ab jetzt fehlt; `null`, wenn sie vollständig weiterläuft. */
function aufzeichnungslucke(status: RecordingStatus, hooksKamenAusDateien: boolean): string | null {
  if (status.abgeschaltetIn !== null) {
    return (
      `Die Hooks von AuditWall sind abgeschaltet worden. Ursache: ${status.abgeschaltetIn.bezeichnung}. ` +
      'Die weiteren Ereignisse dieser Sitzung fehlen in der Akte.'
    );
  }
  const fehlend = hooksKamenAusDateien ? fehlendeEreignisse(status) : [];
  if (fehlend.length === 0) return null;
  const kaputt = status.unlesbar.map((datei) => datei.bezeichnung).join(', ');
  return (
    `Für diese Ereignisse ist kein Hook von AuditWall mehr eingetragen: ${fehlend.join(', ')}. ` +
    'Sie fehlen ab hier in der Akte.' +
    (kaputt !== '' ? ` Nicht lesbar und deshalb wirkungslos: ${kaputt}.` : '')
  );
}

/**
 * Hält fest, dass eine geänderte Einstellung die Aufzeichnung beendet oder
 * lückenhaft macht. `ConfigChange` läuft, bevor Claude Code die Änderung lädt,
 * danach kommt womöglich kein Hook mehr. Verhindert wird die Änderung nicht:
 * Der Nutzer darf AuditWall abschalten, die Akte soll es nur sagen.
 */
function pruefeAufzeichnung(ctx: CliContext, payload: unknown): void {
  const quelle = rawStringField(payload, 'source');
  if (quelle !== undefined && !EINSTELLUNGSQUELLEN.has(quelle)) return;
  const root = resolveAuditRoot(ctx.env);
  const sessionId = rawStringField(payload, 'session_id');
  let befund: string | null = null;
  try {
    const cwd = rawStringField(payload, 'cwd') ?? ctx.cwd;
    const projekt = ctx.env['CLAUDE_PROJECT_DIR']?.trim() ? ctx.env['CLAUDE_PROJECT_DIR'] : cwd;
    const offen = sessionId !== undefined ? findOpenSessionById(root, sessionId) : null;
    // Standen beim Start keine Hooks in den Dateien, kamen sie von woanders
    // (Geräteverwaltung, Plugin) und fehlen dort auch jetzt nicht.
    const vonAnderswo = offen?.manifest?.hook_config_hash === computeHookConfigHash({});
    befund = aufzeichnungslucke(
      claudeRecordingStatus(claudeSettingsFiles(ctx.env, projekt)),
      !vonAnderswo,
    );
    if (befund === null) return;
    if (!offen?.manifest) throw new Error('Zu dieser Meldung gibt es keine offene Sitzung.');
    const { agent } = offen.manifest.session;
    protokolliereLuecke(SessionStore.resumeSession(offen.sessionDir), agent, cwd, befund);
  } catch (fehler) {
    ctx.err(
      `auditwall hook: Geänderte Einstellungen nicht vollständig ausgewertet: ${fehlerText(fehler)}`,
    );
    const marked = recordDroppedEvent(root, {
      event_type: 'policy.decision',
      ...(sessionId !== undefined ? { session_id: sessionId } : {}),
      ...(befund !== null ? { aktion: 'flag', matched_rule_ids: ['recording-off'] } : {}),
      error: befund !== null ? `${befund} ${fehlerText(fehler)}` : fehlerText(fehler),
    });
    if (!marked) {
      ctx.err('auditwall hook: Auch der Lücken-Marker konnte nicht geschrieben werden.');
    }
  }
}

/** Ereignis in der Hash-Kette samt Zeile in `policy-decisions.jsonl`. */
function protokolliereLuecke(
  store: SessionStore,
  agent: AuditEvent['agent'],
  cwd: string,
  befund: string,
): void {
  const risk = { score: 8, level: 'high' as const, signals: ['recording-off'] };
  const eventId = newEventId();
  const observedAt = new Date().toISOString();
  store.appendEvent({
    schema_version: SCHEMA_VERSION,
    event_id: eventId,
    event_type: 'policy.decision',
    agent,
    session: { session_id: store.sessionId, cwd: redactText(cwd, 'standard').redacted },
    time: { observed_at: observedAt },
    risk,
    explanation: { summary: befund, basis: ['event_type'] },
  });
  const zeile = {
    event_id: eventId,
    observed_at: observedAt,
    tool_name: '',
    aktion: 'flag',
    matched_rules: [{ id: 'recording-off', aktion: 'flag', kategorie: 'aufzeichnung' }],
    risk,
    reason: befund,
  };
  appendDateiSicher(
    path.join(store.sessionDir, SESSION_FILES.policyDecisions),
    `${JSON.stringify(zeile)}\n`,
  );
}

/**
 * Führt `auditwall hook` aus. Liefert immer 0 (fail-open); eine Blockade
 * erfolgt ausschließlich über die Entscheidungsausgabe auf stdout.
 */
export async function runHook(ctx: CliContext, args: ParsedArgs): Promise<number> {
  const stdinText = (await ctx.readStdin()).trim();
  if (stdinText === '') {
    // Kein Hook-Payload — nichts zu tun, Session unberührt lassen.
    return 0;
  }

  let payload: unknown;
  try {
    payload = JSON.parse(stdinText);
  } catch {
    ctx.err('auditwall hook: Eingabe auf stdin ist kein gültiges JSON: Event übersprungen.');
    return 0;
  }

  // ADAPTER-ERKENNUNG (Claude vs. Codex vs. Gemini): Der jeweilige Installer trägt
  // das passende Flag (»--codex«/»--gemini«) ins Hook-Kommando ein; das Flag ist das
  // autoritative, verlässliche Signal (Claude bleibt der Default). Es wird
  // KEINE heuristische Payload-Erkennung genutzt, die ein Event fälschlich einem
  // anderen Agenten zuordnen könnte. Der gesamte Parsing-/rawEventName-/Normalize-
  // Pfad wird über diesen einen Adapter-Wert dispatcht.
  const adapterKind = waehleAdapterKind(args);

  // Aus dem ROH-Payload, BEVOR normalisiert und gekappt wird: Steht der Aufruf noch bevor
  // (`PreToolUse`, bei Gemini CLI `BeforeTool`)? Wirft die Normalisierung, muss der Hook
  // auch ohne normalisierten event_type fail-CLOSED antworten (siehe catch unten). Nur
  // Codex kennt für den Ereignisnamen auch »event« und »event_name«.
  const rawEventName = rawEventNameForAdapter(adapterKind, payload);
  if (adapterKind === 'claude' && rawEventName === 'ConfigChange') {
    pruefeAufzeichnung(ctx, payload);
    return 0;
  }
  const rawIsPreTool = rawEventName === 'PreToolUse' || rawEventName === 'BeforeTool';
  const rawSessionId = rawStringField(payload, 'session_id');

  let normEvent: IncomingRawEvent | undefined;
  // Ursprünglicher Roh-Hookname (nur Claude gesetzt): nötig, weil `MessageDisplay`
  // UND `Stop` beide auf `assistant.message` mappen und beide ein `transcript_path`
  // tragen. Ohne die Herkunft wären sie am Reasoning-Gate ununterscheidbar, und ein
  // Turn (Anzeige der Antwort + Turn-Ende) erzeugte MEHRFACH `assistant.reasoning`.
  let claudeOriginHook: string | undefined;
  let eingabe: GepruefteEingabe = { pfade: [], gekuerzt: false };
  try {
    const normalized = normalizeForAdapter(adapterKind, payload);
    if (normalized.kind === 'ignored') {
      // Nicht abgebildetes/unbekanntes Event — still ignorieren.
      return 0;
    }
    normEvent = normalized.event;
    claudeOriginHook = normalized.originHookName;
    // VOR dem Kappen: Pfade bestimmen und merken, ob das Kommando dafür zu lang ist.
    eingabe = pruefeEingabe(normEvent.tool);
    // Angreiferkontrollierte Inhalte kappen, BEVOR Policy und Redaktion sie
    // scannen (Kosten-/ReDoS-Schutz). Die Kappung ist
    // TIEFENBEGRENZT: ein tief verschachteltes tool_input/response bringt
    // capJsonValue NICHT mehr zum Stapelüberlauf, sondern wird als `truncated`
    // vermerkt → fail-CLOSED (input_truncated → ask bei tool.pre).
    const capState: CapState = { truncated: false };
    capNormalizedEvent(normEvent, capState);
    if (capState.truncated) eingabe = { ...eingabe, gekuerzt: true };
  } catch (fehler) {
    // FAIL-CLOSED-Rückgrat: JEDER Wurf in Normalisierung/Kappung
    // (z. B. RangeError bei extrem tief verschachteltem tool_input) darf den
    // Hook NICHT abstürzen lassen, BEVOR geloggt wurde. Sonst verschwände das
    // Event spurlos (kein Lücken-Marker, verify meldete fälschlich „GÜLTIG").
    // Daher: bei PreToolUse ask über stdout ausgeben UND IMMER einen durablen
    // Lücken-Marker schreiben (verify → UNVOLLSTÄNDIG, Exit 3).
    ctx.err(
      `auditwall hook: Event konnte nicht sicher verarbeitet werden (zu komplexe Eingabe?): ${fehlerText(fehler)}`,
    );
    const antwort = rawIsPreTool
      ? antwortOhnePruefung(
          adapterKind,
          'AuditWall konnte diesen Aufruf nicht sicher verarbeiten (zu komplexe oder tief ' +
            'verschachtelte Eingabe).',
        )
      : null;
    if (antwort !== null) ctx.out(antwort.text);
    const marked = recordDroppedEvent(resolveAuditRoot(ctx.env), {
      event_type: rawEventName ?? 'unbekannt',
      ...(rawSessionId !== undefined ? { session_id: rawSessionId } : {}),
      ...(antwort !== null ? { aktion: adapterKind === 'codex' ? 'block' : 'ask' } : {}),
      error: fehlerText(fehler),
    });
    if (!marked) {
      ctx.err(
        'auditwall hook: Auch der Lücken-Marker konnte nicht geschrieben werden. Die ' +
          'Audit-Akte ist unvollständig, und verify kann das nicht anzeigen.',
      );
    }
    return 0;
  }
  // Nach erfolgreicher Normalisierung (der ignored-Pfad hat bereits 0
  // zurückgegeben) ist normEvent gesetzt; die Prüfung engt den Typ ein.
  if (normEvent === undefined) return 0;

  const isPreTool = normEvent.event_type === 'tool.pre';
  const isPostTool = normEvent.event_type === 'tool.post' || normEvent.event_type === 'tool.error';

  // 1) Bei PreToolUse zuerst die Policy auswerten und ggf. blockieren. Der
  //    Entscheidungskanal (stdout) hat Vorrang und ist vom Logging entkoppelt:
  //    Selbst wenn die Protokollierung anschließend scheitert, bleibt eine
  //    bewusste Blockade bestehen.
  let policyInput: PolicyInput | undefined;
  let decision: PolicyDecision | undefined;
  let geladen: GeladeneRegeln | undefined;
  let bindend = false;
  if (isPreTool || isPostTool) {
    geladen = ladeRegeln(resolveAuditRoot(ctx.env));
    for (const hinweis of geladen.hinweise) ctx.err(`auditwall hook: ${hinweis}`);
  }
  if (isPreTool && geladen !== undefined) {
    try {
      policyInput = buildPolicyInput(normEvent, ctx, eingabe);
      decision = entscheidungFuer(adapterKind, werteAus(policyInput, geladen));
      const antwort = antwortAuf(adapterKind, decision);
      if (antwort !== null) ctx.out(antwort.text);
      bindend = antwort?.bindend === true;
      // Risiko der Entscheidung an das tool.pre-Event heften.
      normEvent.risk = {
        score: decision.risk.score,
        level: decision.risk.level,
        signals: decision.risk.signals,
      };
    } catch (fehler) {
      // FAIL-CLOSED: Stürzt die Auswertung an der Eingabe ab, läuft der Aufruf nicht
      // ungeprüft weiter. Die Session wird dadurch nicht zerstört.
      ctx.err(`auditwall hook: Policy-Auswertung fehlgeschlagen: ${fehlerText(fehler)}`);
      ctx.out(
        antwortOhnePruefung(
          adapterKind,
          'AuditWall konnte diese Aktion nicht bewerten (Auswertung fehlgeschlagen).',
        ).text,
      );
    }
  } else if (isPostTool && geladen !== undefined) {
    // Output-basierte Regeln (block-secret-in-output,
    // flag-long-output-with-secrets, flag-mcp-remote) greifen NACH der
    // Ausführung: Die Blockade wirkt nachgelagert (nur Speichern/Anzeigen),
    // aber die Entscheidung MUSS als eigenes Event erscheinen. KEIN stdout —
    // der Seiteneffekt ist bereits eingetreten.
    try {
      // Die Länge der Eingabe zählt hier nicht mehr: Gelaufen ist der Aufruf bereits.
      policyInput = buildPolicyInput(normEvent, ctx, { ...eingabe, gekuerzt: false });
      decision = werteAus(policyInput, geladen);
      normEvent.risk = {
        score: decision.risk.score,
        level: decision.risk.level,
        signals: decision.risk.signals,
      };
    } catch (fehler) {
      // Nachgelagert wird ohnehin nicht blockiert — hier bleibt es fail-open.
      ctx.err(`auditwall hook: Output-Policy-Auswertung fehlgeschlagen: ${fehlerText(fehler)}`);
    }
  }

  // Stand des Git-Projekts vor der Aktion, damit der Beleg danach nur zeigt, was
  // während der Aktion dazukam. Scheitert das, sagt der Beleg, dass der Vergleich fehlt.
  const aufruf = isPreTool && decision?.aktion !== 'block' ? aufrufMitGitBeleg(normEvent) : null;
  if (aufruf !== null) {
    try {
      merkeVorstand(resolveAuditRoot(ctx.env), aufruf, normEvent.cwd ?? ctx.cwd);
    } catch (fehler) {
      ctx.err(`auditwall hook: Stand vor der Aktion nicht erfasst: ${fehlerText(fehler)}`);
    }
  }

  // 2) Logging — fail-open gekapselt, ABER Schreibfehler werden durable
  //    sichtbar gemacht (tamper-evidenter Lücken-Marker), damit ein verworfenes
  //    sicherheitsrelevantes Event (auch eine Blockade) nicht spurlos
  //    verschwindet und die Akte fälschlich „vollständig" wirkt.
  let loggedOk = false;
  try {
    logEvent(ctx, normEvent, {
      isPreTool,
      isPostTool,
      adapterKind,
      bindend,
      ...(args.options['workspace'] !== undefined
        ? { workspaceOverride: args.options['workspace'] }
        : {}),
      ...(policyInput !== undefined ? { policyInput } : {}),
      ...(decision !== undefined ? { decision } : {}),
      ...(geladen !== undefined ? { geladen } : {}),
    });
    loggedOk = true;
  } catch (fehler) {
    ctx.err(
      `auditwall hook: Protokollierung fehlgeschlagen (Session unberührt): ${fehlerText(fehler)}`,
    );
    const marked = recordDroppedEvent(resolveAuditRoot(ctx.env), {
      event_type: normEvent.event_type,
      ...(normEvent.session_id !== undefined ? { session_id: normEvent.session_id } : {}),
      ...(decision !== undefined
        ? {
            aktion: decision.aktion,
            matched_rule_ids: decision.matched_rules.map((r) => r.id),
          }
        : {}),
      error: fehlerText(fehler),
    });
    if (!marked) {
      ctx.err(
        'auditwall hook: Auch der Lücken-Marker konnte nicht geschrieben werden. Die ' +
          'Audit-Akte ist unvollständig, und verify kann das nicht anzeigen.',
      );
    }
  }

  // 3) ADDITIV & FAIL-OPEN: vom Agenten AUSGEGEBENES Reasoning (Modell-Ausgabe)
  //    erfassen — NUR wo belegt (Claude-„thinking"-Blöcke im Transkript) und NUR,
  //    wenn die reguläre Protokollierung der Assistant-Antwort zuvor gelang (sonst
  //    keine Session, an die es angehängt werden könnte). Der Reasoning-Text wird
  //    aus `transcript_path` gelesen, in der Ingest-Pipeline REDIGIERT und als
  //    eigenes `assistant.reasoning`-Event angehängt. Fehlt/leer/kaputt → still
  //    NICHTS (KEIN PHANTOM). Für Codex/Gemini/Aider NICHT (nicht belegt).
  //
  //    GENAU EINMAL PRO TURN: `MessageDisplay` UND `Stop` mappen beide auf
  //    `assistant.message` und tragen beide `transcript_path`. Würden beide (bzw.
  //    mehrfach feuernde MessageDisplay) die Erfassung auslösen, entstünden pro
  //    Turn MEHRERE `assistant.reasoning`-Events (Blähung, falscher Eindruck
  //    mehrfachen „Reasonings"). Wir binden die Erfassung daher an GENAU EINEN
  //    Ursprung: `Stop` (feuert einmal am Turn-Ende und liefert das finale, jüngste
  //    Transkript-Reasoning). Ein abgebrochener Turn ohne `Stop` liefert dann kein
  //    Reasoning — das ist die Grenze (KEIN PHANTOM), keine Erfindung.
  if (loggedOk && adapterKind === 'claude' && claudeOriginHook === 'Stop') {
    try {
      // Durch das adapterKind==='claude'-Gate ist normEvent hier belegbar ein
      // Claude-Rohevent (NormalizedRawEvent); der Ursprung `Stop` mappt zudem
      // stets auf `assistant.message`. Die Reasoning-Extraktion ist nur für Claude
      // belegt. Die Verengung ist sicher (kein Gemini/Codex-Event).
      logClaudeReasoning(
        ctx,
        normEvent as NormalizedRawEvent,
        args.options['workspace'] !== undefined ? args.options['workspace'] : undefined,
      );
    } catch (fehler) {
      ctx.err(
        `auditwall hook: Reasoning-Erfassung übersprungen (Session unberührt): ${fehlerText(fehler)}`,
      );
    }
  }

  return 0;
}

/**
 * Baut das additive `assistant.reasoning`-Rohevent aus dem zugehörigen
 * Assistant-Message-Event und dem (noch rohen) Reasoning-Text. Es erbt Session,
 * Agent, Turn, cwd und Transkript-Pfad, damit es an dieselbe Session angehängt
 * wird. Der Text ist hier noch UNREDIGIERT — die Redaktion erfolgt in der
 * Ingest-Pipeline (siehe {@link logClaudeReasoning}).
 */
function buildReasoningRawEvent(
  normEvent: NormalizedRawEvent,
  reasoningText: string,
): RawIngestEvent {
  return {
    event_type: 'assistant.reasoning',
    ...(normEvent.agent !== undefined ? { agent: { ...normEvent.agent } } : {}),
    ...(normEvent.session_id !== undefined ? { session_id: normEvent.session_id } : {}),
    ...(normEvent.turn_id !== undefined ? { turn_id: normEvent.turn_id } : {}),
    ...(normEvent.transcript_path !== undefined
      ? { transcript_path: normEvent.transcript_path }
      : {}),
    ...(normEvent.cwd !== undefined ? { cwd: normEvent.cwd } : {}),
    reasoning_text: reasoningText,
  };
}

/**
 * Liest belegbares, vom Agenten AUSGEGEBENES Reasoning aus dem Claude-Transkript
 * und hängt es — REDIGIERT — als eigenes `assistant.reasoning`-Event an dieselbe
 * Session an. Liefert das Transkript keinen nicht-leeren Reasoning-Text (aktueller
 * Regelfall: display:"omitted"), wird NICHTS geschrieben (KEIN PHANTOM). Die
 * gesamte Redaktions-/Hash-Ketten-Logik wird über {@link ingestRawEvent}
 * wiederverwendet. Wirft nur bei echten Ingest-Fehlern (der Aufrufer kapselt
 * fail-open).
 */
function logClaudeReasoning(
  ctx: CliContext,
  normEvent: NormalizedRawEvent,
  workspaceOverride: string | undefined,
): void {
  if (normEvent.transcript_path === undefined) return;
  const reasoningText = extractLatestClaudeReasoning(normEvent.transcript_path);
  if (reasoningText === undefined || reasoningText.trim() === '') return;

  const raw = buildReasoningRawEvent(normEvent, reasoningText);
  const root = resolveAuditRoot(ctx.env);
  const config = ensureConfig(root);
  const workspace =
    workspaceOverride !== undefined
      ? sanitizeWorkspace(workspaceOverride)
      : deriveWorkspace(normEvent.cwd, config.workspace_default);

  ingestRawEvent(raw, {
    root,
    workspace,
    workspaceVorgegeben: workspaceOverride !== undefined,
    requestedSessionId: raw.session_id,
    configMode: config.redaction_mode,
    toolVersion: cliMeta().version,
    cwd: ctx.cwd,
    passphrase: ctx.env[PASSPHRASE_ENV],
    env: ctx.env,
  });
}

function fehlerText(fehler: unknown): string {
  return fehler instanceof Error ? fehler.message : String(fehler);
}

interface LogEventContext {
  isPreTool: boolean;
  isPostTool: boolean;
  /** Adapter, der dieses Event lieferte (für die passende Hook-Config-Hash-Quelle). */
  adapterKind: AdapterKind;
  /** Hat der Agent vor der Ausführung eine Sperre oder Rückfrage als Antwort erhalten? */
  bindend: boolean;
  workspaceOverride?: string;
  policyInput?: PolicyInput;
  decision?: PolicyDecision;
  geladen?: GeladeneRegeln;
}

/**
 * Kennung, unter der der Hook den Git-Stand vor einer Aktion ablegt und danach
 * wiederfindet; `null`, wenn das Werkzeug keinen Git-Beleg bekommt. Gemini CLI vergibt
 * keine Aufrufkennung, dort zählen Werkzeug und Eingabe.
 */
function aufrufMitGitBeleg(event: IncomingRawEvent): string | null {
  const { tool, session_id: sitzung = '' } = event;
  if (tool === undefined || !needsGitEvidence(tool.name)) return null;
  const kennung = 'use_id' in tool ? tool.use_id : undefined;
  return JSON.stringify([sitzung, kennung ?? [tool.name, tool.input]]);
}

/** Protokolliert ein normalisiertes Event über die gemeinsame Ingest-Pipeline. */
function logEvent(ctx: CliContext, normEvent: IncomingRawEvent, meta: LogEventContext): void {
  const raw = parseRawIngestEvent(normEvent);
  const root = resolveAuditRoot(ctx.env);
  const config = ensureConfig(root);
  const cwd = normEvent.cwd ?? ctx.cwd;
  const workspace =
    meta.workspaceOverride !== undefined
      ? sanitizeWorkspace(meta.workspaceOverride)
      : deriveWorkspace(normEvent.cwd, config.workspace_default);
  const requestedSessionId = raw.session_id;

  // Sekundäre Nachweise nur beim ÖFFNEN einer neuen Session (session.start).
  // Der Hook-Config-Hash stammt aus der jeweils passenden Konfigurationsquelle:
  // .claude/settings.json (Claude), .codex/hooks.json (Codex),
  // .gemini/settings.json (Gemini).
  const openExtras =
    raw.event_type === 'session.start'
      ? {
          hookConfigHash: readAdapterHookConfigHash(meta.adapterKind, ctx.env, cwd),
          repoHash: currentHead(cwd),
        }
      : {};

  const aufruf = meta.isPostTool ? aufrufMitGitBeleg(normEvent) : null;

  const ergebnis = ingestRawEvent(raw, {
    root,
    workspace,
    workspaceVorgegeben: meta.workspaceOverride !== undefined,
    requestedSessionId,
    configMode: config.redaction_mode,
    toolVersion: cliMeta().version,
    cwd: ctx.cwd,
    passphrase: ctx.env[PASSPHRASE_ENV],
    env: ctx.env,
    ...openExtras,
    // Geänderte Dateien nach beobachteten Datei-/Shell-Tools erfassen.
    ...(aufruf !== null
      ? {
          enrich: ({
            rawEvent,
            sessionDir,
            eventId,
            redactionMode,
          }): readonly RedactionFinding[] => {
            const { evidence, findings } = captureGitEvidence({
              cwd,
              root,
              sessionDir,
              eventId,
              redactionMode,
              vorstand: holeVorstand(root, aufruf),
            });
            rawEvent.git = evidence;
            return findings;
          },
        }
      : {}),
  });

  // Policy-Entscheidung als eigenes Event + Zeile in policy-decisions.jsonl —
  // für PreToolUse (vor Ausführung) UND PostToolUse (Output-Regeln, nachgelagert).
  if (
    (meta.isPreTool || meta.isPostTool) &&
    meta.decision !== undefined &&
    meta.policyInput !== undefined
  ) {
    logPolicyDecision(
      ergebnis.store,
      ergebnis.event,
      meta.policyInput,
      meta.decision,
      meta.bindend,
      meta.geladen,
    );
  }
}

/**
 * Hängt das `policy.decision`-Event (Store) + die jsonl-Zeile an. `bindend` sagt, ob
 * der Agent eine Sperre oder Rückfrage vor der Ausführung als Antwort erhält.
 */
function logPolicyDecision(
  store: SessionStore,
  toolEvent: AuditEvent,
  input: PolicyInput,
  decision: PolicyDecision,
  bindend: boolean,
  geladen: GeladeneRegeln | undefined,
): void {
  const observedAt = toolEvent.time.observed_at;
  // Begründung und Signale sind AUSSCHLIESSLICH statische Regel-Texte (ID,
  // deutsche Beschreibung, Kategorie, Score) — sie enthalten KEINE Roh-/
  // Nutzerwerte (das Kommando fließt nicht in die Begründung ein). Sie werden
  // daher unverändert gespeichert; eine Redaktion würde legitime deutsche
  // Beschreibungen (z. B. „Produktions-/Systempfad") fälschlich verstümmeln.
  store.appendEvent({
    schema_version: SCHEMA_VERSION,
    event_id: newEventId(),
    event_type: 'policy.decision',
    agent: toolEvent.agent,
    session: { session_id: store.sessionId, cwd: toolEvent.session.cwd },
    time: { observed_at: observedAt },
    policy: {
      action: decision.aktion,
      enforced: bindend,
      event_ref: toolEvent.event_id,
    },
    risk: {
      score: decision.risk.score,
      level: decision.risk.level,
      signals: [...decision.risk.signals],
    },
    explanation: {
      summary:
        geladen?.regelwerk === 'standard-weil-policy.json-unlesbar'
          ? `${decision.begruendung} policy.json war nicht lesbar, deshalb galten die Standardregeln.`
          : decision.begruendung,
      basis: ['event_type'],
    },
  });

  appendPolicyDecisionLine(
    store.sessionDir,
    toolEvent.event_id,
    observedAt,
    input,
    decision,
    geladen,
  );
}
