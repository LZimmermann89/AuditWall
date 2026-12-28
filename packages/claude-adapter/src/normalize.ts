/**
 * normalize.ts — Übersetzung eines Claude-Code-Hook-Events in ein *Rohevent*
 * im Format, das die bestehende Ingest-Pipeline (`auditwall ingest`,
 * `packages/cli/src/raw-event.ts`) erwartet.
 *
 * Das Rohevent wird NICHT direkt gespeichert: Die Ingest-Pipeline validiert es,
 * redigiert alle Inhalte (Redactor), erzeugt die Erklärung (Explainer) und hängt
 * es append-only an die Hash-Kette an (Audit Store). Dieser Normalizer erzeugt
 * also nur die Eingabe — die gesamte Beweislogik bleibt wiederverwendet.
 *
 * WICHTIG — Feldnamen der Ingest-Pipeline: Die Pipeline liest die Inhaltsfelder
 * unter den Schlüsseln `prompt` und `message` (jeweils String oder `{text}`) und
 * überführt sie intern in `prompt_text` / `message_text`. Wir emittieren daher
 * `prompt` bzw. `message` — nur so kommen die Inhalte tatsächlich an.
 *
 * Grenzen: Erfasst werden ausschließlich
 * die von Claude-Hooks GELIEFERTEN, beobachtbaren Ereignisse. Nicht jeder
 * OS-Side-Effect ist über Hooks sichtbar. Der Normalizer erfindet nichts.
 */

import {
  parseStartSource,
  type EventType,
  type JsonValue,
  type RiskLevel,
  type StartSource,
} from '@auditwall/audit-store';

import { safeParseClaudeHookPayload } from './claude-events.js';

/**
 * Mapping-Tabelle: Claude-Hook-Event → normalisierter `event_type` (Schema 0.1.0).
 *
 * | Claude-Hook-Event   | event_type          | Anmerkung |
 * | ------------------- | ------------------- | --------- |
 * | SessionStart        | session.start       | source + Modellkennung |
 * | SessionEnd          | session.end         | finalisiert die Session (einziger Abschluss) |
 * | UserPromptSubmit    | prompt.user         | Prompt-Text |
 * | MessageDisplay      | assistant.message   | sichtbare Assistant-Antwort |
 * | Stop                | assistant.message   | finale Turn-Antwort (`last_assistant_message`) |
 * | SubagentStop        | subagent.stop       | Subagent beendet |
 * | PreToolUse          | tool.pre            | Tool-Call vor Ausführung |
 * | PostToolUse         | tool.post           | tool.error, falls `tool_succeeded === false` |
 * | PostToolUseFailure  | tool.error          | Tool-Fehler |
 * | PermissionRequest   | approval.requested  | Bitte um Freigabe; der Ausgang steht nicht im Eingang |
 * | PermissionDenied    | approval.blocked    | Ablehnung durch den Auto-Modus, mit Begründung |
 * | SubagentStart       | subagent.start      | Subagent gestartet |
 * | TaskCreated         | task.created        | Plan-/Approval-Schritt |
 * | TaskCompleted       | task.completed      | Plan-/Approval-Schritt |
 *
 * NUR `SessionEnd` wird auf `session.end` abgebildet. `Stop` feuert am Ende
 * JEDES Turns; würde es die Session finalisieren, würde die Session nach dem
 * ersten Turn abgeschlossen und alle folgenden Events (nächster Prompt, Tools)
 * abgelehnt. `Stop` liefert stattdessen die finale sichtbare Antwort des Turns
 * (`assistant.message`).
 *
 * Nicht abgebildete Events (z. B. PreCompact, PostCompact, FileChanged,
 * CwdChanged, Notification) sowie unbekannte/neue Event-Namen werden sauber
 * ignoriert (siehe {@link normalizeClaudeEvent}) — NIE mit einem Absturz.
 */
export const CLAUDE_EVENT_TO_TYPE = {
  SessionStart: 'session.start',
  SessionEnd: 'session.end',
  UserPromptSubmit: 'prompt.user',
  MessageDisplay: 'assistant.message',
  Stop: 'assistant.message',
  SubagentStop: 'subagent.stop',
  PreToolUse: 'tool.pre',
  PostToolUse: 'tool.post',
  PostToolUseFailure: 'tool.error',
  PermissionRequest: 'approval.requested',
  PermissionDenied: 'approval.blocked',
  SubagentStart: 'subagent.start',
  TaskCreated: 'task.created',
  TaskCompleted: 'task.completed',
} as const satisfies Record<string, EventType>;

/** Claude-Hook-Events, die auf ein normalisiertes Event abgebildet werden. */
export type MappedClaudeEvent = keyof typeof CLAUDE_EVENT_TO_TYPE;

/** Agent-Kennung des Claude-Adapters im Rohevent. */
export const CLAUDE_AGENT_NAME = 'claude-code';

/** Git-Kontext im Rohevent (best effort; von der Ingest-Pipeline redigiert). */
export interface NormalizedGit {
  repo_root?: string;
  branch?: string;
  head_before?: string;
  head_after?: string;
  diff_ref?: string;
}

/**
 * Rohevent im Format der Ingest-Pipeline. Inhalte sind hier noch UNREDIGIERT —
 * die Redaktion erfolgt in `auditwall ingest`, nicht hier.
 */
export interface NormalizedRawEvent {
  event_type: EventType;
  /** Gemeldeter Anlass, nur bei `session.start`. */
  start_source?: StartSource;
  agent: { name: typeof CLAUDE_AGENT_NAME; version: string; model?: string };
  session_id?: string;
  turn_id?: string;
  transcript_path?: string;
  cwd?: string;
  observed_at?: string;
  duration_ms?: number;
  tool?: { name: string; use_id?: string; input?: JsonValue; response?: JsonValue };
  /** Wire-Schlüssel `prompt` (nur bei event_type `prompt.user`). */
  prompt?: string;
  /** Wire-Schlüssel `message` (nur bei event_type `assistant.message`). */
  message?: string;
  git?: NormalizedGit;
  risk?: { score: number; level: RiskLevel; signals: string[] };
}

/** Ergebnis der Normalisierung: entweder ein Rohevent oder eine Ignorier-Notiz. */
export type NormalizeResult =
  | { kind: 'event'; claudeEvent: string; event: NormalizedRawEvent }
  | { kind: 'ignored'; claudeEvent: string; reason: string };

/** Optionen der Normalisierung (Injektionen des Hook-Runners für Determinismus/Testbarkeit). */
export interface NormalizeOptions {
  /** Beobachtungszeitpunkt (ISO 8601 UTC). Default: von der Ingest-Pipeline gesetzt. */
  observedAt?: string;
  /** Bekannte Claude-Code-Version (z. B. aus der Umgebung). Default: „unknown". */
  agentVersion?: string;
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

function asFiniteNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

/** Extrahiert best effort einen Textauszug aus einem MessageDisplay-Feld. */
function extractDisplayText(data: Record<string, unknown>): string | undefined {
  const direct = asString(data['message']) ?? asString(data['text']);
  if (direct !== undefined) {
    return direct;
  }
  const message = data['message'];
  if (typeof message === 'object' && message !== null && !Array.isArray(message)) {
    const text = asString((message as Record<string, unknown>)['text']);
    if (text !== undefined) {
      return text;
    }
  }
  return extractContentText(data['content']);
}

/** Zieht Text aus einem `content`-Feld (String, `{text}` oder Array von Blöcken). */
function extractContentText(content: unknown): string | undefined {
  if (typeof content === 'string') {
    return content;
  }
  if (Array.isArray(content)) {
    const parts: string[] = [];
    for (const block of content) {
      if (typeof block === 'string') {
        parts.push(block);
      } else if (typeof block === 'object' && block !== null) {
        const text = asString((block as Record<string, unknown>)['text']);
        if (text !== undefined) {
          parts.push(text);
        }
      }
    }
    return parts.length > 0 ? parts.join('') : undefined;
  }
  if (typeof content === 'object' && content !== null) {
    return asString((content as Record<string, unknown>)['text']);
  }
  return undefined;
}

/** Best-effort-Git-Block aus einem mitgelieferten `git`-Feld (kann fehlen). */
function extractGit(value: unknown): NormalizedGit | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return undefined;
  }
  const record = value as Record<string, unknown>;
  const git: NormalizedGit = {};
  for (const feld of ['repo_root', 'branch', 'head_before', 'head_after', 'diff_ref'] as const) {
    const wert = asString(record[feld]);
    if (wert !== undefined) {
      git[feld] = wert;
    }
  }
  return Object.keys(git).length > 0 ? git : undefined;
}

/**
 * Baut den Tool-Block aus den Angaben zum Werkzeug, falls vorhanden. Ein Fehlschlag
 * bringt statt einer Antwort das Feld `error` mit, eine Ablehnung das Feld `reason`.
 */
function buildTool(data: Record<string, unknown>): NormalizedRawEvent['tool'] | undefined {
  const name = asString(data['tool_name']);
  if (name === undefined || name.trim() === '') {
    return undefined;
  }
  const tool: NonNullable<NormalizedRawEvent['tool']> = { name };
  const useId = asString(data['tool_use_id'])?.trim();
  if (useId !== undefined && useId !== '') {
    tool.use_id = useId;
  }
  if (data['tool_input'] !== undefined) {
    tool.input = data['tool_input'] as JsonValue;
  }
  const fehler = asString(data['error']);
  const grund = asString(data['reason']);
  if (data['tool_response'] !== undefined) {
    tool.response = data['tool_response'] as JsonValue;
  } else if (fehler !== undefined) {
    tool.response = { error: fehler };
  } else if (grund !== undefined) {
    tool.response = { reason: grund };
  }
  return tool;
}

/** Bestimmt den Ziel-`event_type` inklusive der ereignisspezifischen Sonderfälle. */
function resolveEventType(hookEventName: string, data: Record<string, unknown>): EventType | null {
  if (!Object.prototype.hasOwnProperty.call(CLAUDE_EVENT_TO_TYPE, hookEventName)) {
    return null;
  }
  const base = CLAUDE_EVENT_TO_TYPE[hookEventName as MappedClaudeEvent];
  if (hookEventName === 'PostToolUse' && data['tool_succeeded'] === false) {
    return 'tool.error';
  }
  return base;
}

/**
 * Übersetzt ein Claude-Code-Hook-Event in ein Rohevent der Ingest-Pipeline.
 *
 * Robustheit ist oberstes Gebot: bei unbrauchbarer Eingabe, unbekanntem oder
 * nicht abgebildetem Event-Namen wird `{ kind: 'ignored', … }` zurückgegeben —
 * NIEMALS ein geworfener Fehler. So kann der Hook-Runner die Session bei
 * Versionsdrift oder Fremd-Events unbeschadet fortsetzen (fail-open beim Logging).
 */
export function normalizeClaudeEvent(
  payload: unknown,
  options: NormalizeOptions = {},
): NormalizeResult {
  const parsed = safeParseClaudeHookPayload(payload);
  if (!parsed.success) {
    return { kind: 'ignored', claudeEvent: '(unlesbar)', reason: parsed.error };
  }
  const { hookEventName, data } = parsed.payload;

  const eventType = resolveEventType(hookEventName, data);
  if (eventType === null) {
    return {
      kind: 'ignored',
      claudeEvent: hookEventName,
      reason:
        `Claude-Event »${hookEventName}« wird im Schema 0.1.0 nicht abgebildet und ` +
        'daher nicht aufgezeichnet.',
    };
  }

  const version = options.agentVersion ?? asString(data['version']) ?? 'unknown';
  const model = asString(data['model']);
  const agent: NormalizedRawEvent['agent'] =
    model !== undefined
      ? { name: CLAUDE_AGENT_NAME, version, model }
      : { name: CLAUDE_AGENT_NAME, version };

  const sessionId = asString(data['session_id']);
  const turnId = asString(data['prompt_id']);
  const transcriptPath = asString(data['transcript_path']);
  const cwd = asString(data['cwd']);
  const durationMs = asFiniteNumber(data['duration_ms']);
  const git = extractGit(data['git']);
  const tool = buildTool(data);

  // Inhaltsfelder NUR beim jeweils passenden event_type setzen (Schema-Kopplung).
  let prompt: string | undefined;
  if (eventType === 'prompt.user') {
    prompt = asString(data['prompt']);
  }
  let message: string | undefined;
  if (eventType === 'assistant.message') {
    message = asString(data['last_assistant_message']) ?? extractDisplayText(data);
  }

  const startSource = eventType === 'session.start' ? parseStartSource(data['source']) : undefined;

  const event: NormalizedRawEvent = {
    event_type: eventType,
    agent,
    ...(startSource !== undefined ? { start_source: startSource } : {}),
    ...(sessionId !== undefined ? { session_id: sessionId } : {}),
    ...(turnId !== undefined ? { turn_id: turnId } : {}),
    ...(transcriptPath !== undefined ? { transcript_path: transcriptPath } : {}),
    ...(cwd !== undefined ? { cwd } : {}),
    ...(options.observedAt !== undefined ? { observed_at: options.observedAt } : {}),
    ...(durationMs !== undefined ? { duration_ms: durationMs } : {}),
    ...(tool !== undefined ? { tool } : {}),
    ...(prompt !== undefined ? { prompt } : {}),
    ...(message !== undefined ? { message } : {}),
    ...(git !== undefined ? { git } : {}),
  };

  return { kind: 'event', claudeEvent: hookEventName, event };
}
