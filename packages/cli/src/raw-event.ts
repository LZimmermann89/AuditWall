/**
 * Rohformat für `auditwall ingest`.
 *
 * Adapter und manuelle Aufrufer liefern EIN Event-JSON auf stdin:
 *
 *   {
 *     "event_type": "tool.post",              // Pflicht (Schema 0.1.0)
 *     "agent":      {"name", "version", "model"},
 *     "session_id": "abc123",
 *     "turn_id":    "…", "transcript_path": "…", "cwd": "…",
 *     "observed_at": "2026-07-05T12:32:10.123Z",  // Default: jetzt (UTC)
 *     "duration_ms": 4821,
 *     "tool":    {"name": "Bash", "use_id": "…", "input": {...}, "response": {...}},
 *     "prompt":  "…" | {"text": "…"},          // nur bei prompt.user
 *     "message": "…" | {"text": "…"},          // nur bei assistant.message
 *     "git":     {"repo_root", "branch", "head_before", "head_after", "diff_ref"},
 *     "risk":    {"score", "level", "signals"}  // optional
 *   }
 *
 * Unbekannte Zusatzfelder werden ignoriert (Vorwärtskompatibilität).
 * Die Inhalte (`tool.input`, `tool.response`, `prompt`, `message`) sind hier
 * noch ROH — sie werden von `ingest` VOR dem Speichern redigiert.
 * Validiert wird ohne externe Schema-Bibliothek (keine neuen
 * Runtime-Dependencies in der CLI).
 */

import {
  EVENT_TYPES,
  ISO_UTC_REGEX,
  RISK_LEVELS,
  START_SOURCES,
  parseStartSource,
  type EventType,
  type GitFileChange,
  type JsonValue,
  type RiskLevel,
  type StartSource,
} from '@auditwall/audit-store';

import { CliError } from './context.js';

/** Agent-Angaben im Rohformat (alle Felder optional). */
export interface RawAgent {
  name?: string;
  version?: string;
  model?: string;
}

/** Tool-Aufruf im Rohformat — `input`/`response` sind noch NICHT redigiert. */
export interface RawTool {
  name: string;
  /** Kennung des Aufrufs, falls der Agent eine liefert. */
  use_id?: string;
  input?: JsonValue;
  response?: JsonValue;
}

/** Git-Kontext im Rohformat (alle Felder optional, leer = kein Repo). */
export interface RawGit {
  repo_root?: string;
  branch?: string;
  head_before?: string;
  head_after?: string;
  diff_ref?: string;
  /** Die folgenden Felder setzt nur der eigene Hook (siehe `git-evidence.ts`). */
  compared_to?: 'before-action' | 'last-commit';
  files?: GitFileChange[];
  files_total?: number;
}

/** Risiko-Angaben im Rohformat (optional). */
export interface RawRisk {
  score: number;
  level: RiskLevel;
  signals: string[];
}

/** Normalisiertes Rohevent nach der Validierung. */
export interface RawIngestEvent {
  event_type: EventType;
  agent?: RawAgent;
  session_id?: string;
  turn_id?: string;
  transcript_path?: string;
  cwd?: string;
  observed_at?: string;
  duration_ms?: number;
  tool?: RawTool;
  /** Roher (unredigierter) Prompt-Text — nur bei `prompt.user`. */
  prompt_text?: string;
  /** Rohe (unredigierte) sichtbare Assistant-Antwort — nur bei `assistant.message`. */
  message_text?: string;
  /**
   * Rohes (unredigiertes), vom Agenten AUSGEGEBENES Reasoning — nur bei
   * `assistant.reasoning`. Modell-Ausgabe (kein interner Gedanke); wird von
   * `ingest` VOR dem Speichern redigiert.
   */
  reasoning_text?: string;
  git?: RawGit;
  risk?: RawRisk;
  /** Gemeldeter Anlass, nur bei `session.start`. */
  start_source?: StartSource;
}

function istRecord(wert: unknown): wert is Record<string, unknown> {
  return typeof wert === 'object' && wert !== null && !Array.isArray(wert);
}

function optionalString(record: Record<string, unknown>, feld: string): string | undefined {
  const wert = record[feld];
  if (wert === undefined || wert === null) {
    return undefined;
  }
  if (typeof wert !== 'string') {
    throw new CliError(`Ungültiges Event: Feld »${feld}« muss ein String sein.`);
  }
  return wert;
}

/** Liest `prompt`/`message`: erlaubt sind ein String oder `{text: "…"}`. */
function textFeld(record: Record<string, unknown>, feld: string): string | undefined {
  const wert = record[feld];
  if (wert === undefined || wert === null) {
    return undefined;
  }
  if (typeof wert === 'string') {
    return wert;
  }
  if (istRecord(wert) && typeof wert['text'] === 'string') {
    return wert['text'];
  }
  throw new CliError(
    `Ungültiges Event: Feld »${feld}« muss ein String oder ein Objekt {text: "…"} sein.`,
  );
}

function parseAgent(record: Record<string, unknown>): RawAgent | undefined {
  const roh = record['agent'];
  if (roh === undefined || roh === null) {
    return undefined;
  }
  if (!istRecord(roh)) {
    throw new CliError('Ungültiges Event: Feld »agent« muss ein Objekt sein.');
  }
  const agent: RawAgent = {};
  const name = optionalString(roh, 'name');
  const version = optionalString(roh, 'version');
  const model = optionalString(roh, 'model');
  if (name !== undefined) agent.name = name;
  if (version !== undefined) agent.version = version;
  if (model !== undefined) agent.model = model;
  return agent;
}

function parseTool(record: Record<string, unknown>): RawTool | undefined {
  const roh = record['tool'];
  if (roh === undefined || roh === null) {
    return undefined;
  }
  if (!istRecord(roh)) {
    throw new CliError('Ungültiges Event: Feld »tool« muss ein Objekt sein.');
  }
  const name = roh['name'];
  if (typeof name !== 'string' || name.trim() === '') {
    throw new CliError('Ungültiges Event: »tool.name« ist Pflicht und darf nicht leer sein.');
  }
  const tool: RawTool = { name };
  const useId = roh['use_id'];
  if (useId !== undefined && useId !== null) {
    if (typeof useId !== 'string' || useId.trim() === '') {
      throw new CliError('Ungültiges Event: »tool.use_id« muss ein nicht leerer String sein.');
    }
    tool.use_id = useId;
  }
  if (roh['input'] !== undefined) tool.input = roh['input'] as JsonValue;
  if (roh['response'] !== undefined) tool.response = roh['response'] as JsonValue;
  return tool;
}

function parseGit(record: Record<string, unknown>): RawGit | undefined {
  const roh = record['git'];
  if (roh === undefined || roh === null) {
    return undefined;
  }
  if (!istRecord(roh)) {
    throw new CliError('Ungültiges Event: Feld »git« muss ein Objekt sein.');
  }
  const git: RawGit = {};
  for (const feld of ['repo_root', 'branch', 'head_before', 'head_after', 'diff_ref'] as const) {
    const wert = roh[feld];
    if (wert === undefined || wert === null) {
      continue;
    }
    if (typeof wert !== 'string') {
      throw new CliError(`Ungültiges Event: Feld »git.${feld}« muss ein String sein.`);
    }
    git[feld] = wert;
  }
  return git;
}

function parseRisk(record: Record<string, unknown>): RawRisk | undefined {
  const roh = record['risk'];
  if (roh === undefined || roh === null) {
    return undefined;
  }
  if (!istRecord(roh)) {
    throw new CliError('Ungültiges Event: Feld »risk« muss ein Objekt sein.');
  }
  const score = roh['score'];
  const level = roh['level'];
  const signals = roh['signals'];
  if (typeof score !== 'number' || !Number.isFinite(score) || score < 0) {
    throw new CliError('Ungültiges Event: »risk.score« muss eine Zahl ≥ 0 sein.');
  }
  if (typeof level !== 'string' || !(RISK_LEVELS as readonly string[]).includes(level)) {
    throw new CliError(
      `Ungültiges Event: »risk.level« muss eine der Stufen ${RISK_LEVELS.join(', ')} sein.`,
    );
  }
  if (!Array.isArray(signals) || signals.some((s) => typeof s !== 'string')) {
    throw new CliError('Ungültiges Event: »risk.signals« muss ein Array aus Strings sein.');
  }
  return { score, level: level as RiskLevel, signals: signals as string[] };
}

/**
 * Validiert und normalisiert ein Rohevent von stdin.
 * Wirft {@link CliError} (Exit 2) mit deutschen Meldungen bei Verstößen.
 */
export function parseRawIngestEvent(wert: unknown): RawIngestEvent {
  if (!istRecord(wert)) {
    throw new CliError(
      'Ungültiges Event: Auf stdin wird EIN JSON-Objekt erwartet (siehe »auditwall help ingest«).',
    );
  }

  const eventType = wert['event_type'];
  if (typeof eventType !== 'string' || eventType.trim() === '') {
    throw new CliError('Ungültiges Event: Pflichtfeld »event_type« fehlt.');
  }
  if (!(EVENT_TYPES as readonly string[]).includes(eventType)) {
    throw new CliError(
      `Ungültiges Event: unbekannter event_type »${eventType}«. ` +
        `Gültig sind: ${EVENT_TYPES.join(', ')}.`,
    );
  }

  const ergebnis: RawIngestEvent = { event_type: eventType as EventType };

  const agent = parseAgent(wert);
  if (agent !== undefined) ergebnis.agent = agent;

  for (const feld of ['session_id', 'turn_id', 'transcript_path', 'cwd'] as const) {
    const stringWert = optionalString(wert, feld);
    if (stringWert !== undefined) ergebnis[feld] = stringWert;
  }

  const startSource = wert['start_source'];
  if (startSource !== undefined && startSource !== null) {
    const anlass = parseStartSource(startSource);
    if (anlass === undefined) {
      throw new CliError(
        `Ungültiges Event: »start_source« muss einer dieser Werte sein: ${START_SOURCES.join(', ')}.`,
      );
    }
    if (ergebnis.event_type !== 'session.start') {
      throw new CliError(
        'Ungültiges Event: »start_source« ist nur bei event_type »session.start« erlaubt.',
      );
    }
    ergebnis.start_source = anlass;
  }

  const observedAt = optionalString(wert, 'observed_at');
  if (observedAt !== undefined) {
    if (!ISO_UTC_REGEX.test(observedAt)) {
      throw new CliError(
        'Ungültiges Event: »observed_at« muss ISO 8601 in UTC sein (z. B. 2026-07-05T12:32:10.123Z).',
      );
    }
    ergebnis.observed_at = observedAt;
  }

  const durationMs = wert['duration_ms'];
  if (durationMs !== undefined && durationMs !== null) {
    if (typeof durationMs !== 'number' || !Number.isInteger(durationMs) || durationMs < 0) {
      throw new CliError('Ungültiges Event: »duration_ms« muss eine ganze Zahl ≥ 0 sein.');
    }
    ergebnis.duration_ms = durationMs;
  }

  const tool = parseTool(wert);
  if (tool !== undefined) ergebnis.tool = tool;

  const promptText = textFeld(wert, 'prompt');
  if (promptText !== undefined) {
    if (ergebnis.event_type !== 'prompt.user') {
      throw new CliError(
        'Ungültiges Event: »prompt« ist nur bei event_type »prompt.user« erlaubt.',
      );
    }
    ergebnis.prompt_text = promptText;
  }

  const messageText = textFeld(wert, 'message');
  if (messageText !== undefined) {
    if (ergebnis.event_type !== 'assistant.message') {
      throw new CliError(
        'Ungültiges Event: »message« ist nur bei event_type »assistant.message« erlaubt.',
      );
    }
    ergebnis.message_text = messageText;
  }

  // Vom Agenten AUSGEGEBENES Reasoning (Modell-Ausgabe) — additiv, nur beim
  // eigens dafür vorgesehenen Event-Typ. Der Inhalt ist hier noch ROH und wird
  // von `ingest` VOR dem Speichern redigiert.
  const reasoningText = textFeld(wert, 'reasoning');
  if (reasoningText !== undefined) {
    if (ergebnis.event_type !== 'assistant.reasoning') {
      throw new CliError(
        'Ungültiges Event: »reasoning« ist nur bei event_type »assistant.reasoning« erlaubt.',
      );
    }
    ergebnis.reasoning_text = reasoningText;
  }

  const git = parseGit(wert);
  if (git !== undefined) ergebnis.git = git;

  const risk = parseRisk(wert);
  if (risk !== undefined) ergebnis.risk = risk;

  return ergebnis;
}
