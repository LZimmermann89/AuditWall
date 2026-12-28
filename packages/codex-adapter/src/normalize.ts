/**
 * normalize.ts — Übersetzung eines Codex-Command-Hook-Events in ein *Rohevent*
 * im Format, das die bestehende Ingest-Pipeline (`auditwall ingest`/`hook`,
 * `packages/cli/src/raw-event.ts`) erwartet — DIESELBE Pipeline wie beim
 * Claude-Adapter. Redaction, Hash-Kette, Policy und Explainer werden vollständig
 * wiederverwendet; dieser Normalizer erzeugt nur die Eingabe.
 *
 * WICHTIG — Feldnamen der Ingest-Pipeline: Die Pipeline liest die Inhaltsfelder
 * unter den Schlüsseln `prompt` und `message` und überführt sie intern in
 * `prompt_text` / `message_text`. Wir emittieren daher `prompt` bzw. `message`.
 *
 *   | Codex-Hook-Event  | event_type         | Anmerkung |
 *   | ----------------- | ------------------ | --------- |
 *   | SessionStart      | session.start      | source + Modellkennung |
 *   | UserPromptSubmit  | prompt.user        | Prompt-Text |
 *   | PreToolUse        | tool.pre           | Bash, apply_patch, MCP, lokale Funktionswerkzeuge |
 *   | PermissionRequest | approval.requested | ohne Aufrufkennung; die Antwort des Nutzers meldet Codex nicht |
 *   | PostToolUse       | tool.post          | tool.error, wenn die Antwort einen Fehlschlag belegt |
 *   | SubagentStart     | subagent.start     | |
 *   | SubagentStop      | subagent.stop      | |
 *   | Stop              | assistant.message  | letzte sichtbare Antwort des Zugs |
 *   | SessionEnd        | session.end        | finalisiert die Session |
 *
 * Grenzen von Codex, an denen die Akte nichts ergänzt:
 *   - Zu Shell-Befehlen liefert Codex nur den Ausgabetext, keinen Exit-Code. Ein
 *     gescheiterter Befehl ist deshalb nicht als Fehler zu erkennen.
 *   - Scheitert ein anderes Werkzeug, kommt gar kein PostToolUse.
 *   - Werkzeuge, die beim Anbieter laufen (Websuche), lösen keinen Hook aus.
 *   - Hält Codex ein Programm offen und schickt ihm später Eingaben, meldet es nur den
 *     Start des Programms.
 *   - Patches, die das Modell über die Shell schreibt, melden nur ihren Beginn.
 *
 * Nicht abgebildete oder unbekannte Event-Namen werden sauber ignoriert
 * (`{ kind: 'ignored' }`) — NIE mit einem Absturz (fail-open beim Logging).
 */

import {
  parseStartSource,
  type EventType,
  type JsonValue,
  type RiskLevel,
  type StartSource,
} from '@auditwall/audit-store';

import { safeParseCodexHookPayload } from './codex-events.js';

/** Mapping-Tabelle: Codex-Hook-Event → normalisierter `event_type` (Schema 0.1.0). */
export const CODEX_EVENT_TO_TYPE = {
  SessionStart: 'session.start',
  UserPromptSubmit: 'prompt.user',
  PreToolUse: 'tool.pre',
  PermissionRequest: 'approval.requested',
  PostToolUse: 'tool.post',
  SubagentStart: 'subagent.start',
  SubagentStop: 'subagent.stop',
  Stop: 'assistant.message',
  SessionEnd: 'session.end',
} as const satisfies Record<string, EventType>;

/** Codex-Hook-Events, die auf ein normalisiertes Event abgebildet werden. */
export type MappedCodexEvent = keyof typeof CODEX_EVENT_TO_TYPE;

/** Agent-Kennung des Codex-Adapters im Rohevent. */
export const CODEX_AGENT_NAME = 'codex';

/** Git-Kontext im Rohevent (best effort; von der Ingest-Pipeline redigiert). */
export interface CodexNormalizedGit {
  repo_root?: string;
  branch?: string;
  head_before?: string;
  head_after?: string;
  diff_ref?: string;
}

/**
 * Rohevent im Format der Ingest-Pipeline. Inhalte sind hier noch UNREDIGIERT —
 * die Redaktion erfolgt in `auditwall hook`/`ingest`, nicht hier.
 *
 * Strukturgleich mit dem Rohevent des Claude-Adapters, damit `packages/cli`
 * dieselbe Ingest-Logik ohne Sonderpfade wiederverwenden kann — einziger
 * Unterschied ist `agent.name = 'codex'`.
 */
export interface CodexNormalizedRawEvent {
  event_type: EventType;
  /** Gemeldeter Anlass, nur bei `session.start`. */
  start_source?: StartSource;
  agent: { name: typeof CODEX_AGENT_NAME; version: string; model?: string };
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
  git?: CodexNormalizedGit;
  risk?: { score: number; level: RiskLevel; signals: string[] };
}

/** Ergebnis der Normalisierung: entweder ein Rohevent oder eine Ignorier-Notiz. */
export type CodexNormalizeResult =
  | { kind: 'event'; codexEvent: string; event: CodexNormalizedRawEvent }
  | { kind: 'ignored'; codexEvent: string; reason: string };

/** Optionen der Normalisierung (Injektionen des Hook-Runners für Determinismus/Testbarkeit). */
export interface CodexNormalizeOptions {
  /** Beobachtungszeitpunkt (ISO 8601 UTC). Default: von der Ingest-Pipeline gesetzt. */
  observedAt?: string;
  /** Bekannte Codex-Version (z. B. aus der Umgebung). Default: „unknown". */
  agentVersion?: string;
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

/** Erstes gesetztes String-Feld aus einer Alias-Liste (best effort). */
function firstString(data: Record<string, unknown>, felder: readonly string[]): string | undefined {
  for (const feld of felder) {
    const wert = asString(data[feld]);
    if (wert !== undefined) {
      return wert;
    }
  }
  return undefined;
}

/** Erster gesetzter (nicht-undefined) Wert aus einer Alias-Liste. */
function firstDefined(data: Record<string, unknown>, felder: readonly string[]): unknown {
  for (const feld of felder) {
    if (data[feld] !== undefined) {
      return data[feld];
    }
  }
  return undefined;
}

/** Best-effort-Git-Block aus einem mitgelieferten `git`-Feld (kann fehlen). */
function extractGit(value: unknown): CodexNormalizedGit | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return undefined;
  }
  const record = value as Record<string, unknown>;
  const git: CodexNormalizedGit = {};
  for (const feld of ['repo_root', 'branch', 'head_before', 'head_after', 'diff_ref'] as const) {
    const wert = asString(record[feld]);
    if (wert !== undefined) {
      git[feld] = wert;
    }
  }
  return Object.keys(git).length > 0 ? git : undefined;
}

/**
 * Baut den Tool-Block aus toolname/tool_input/tool_response (jeweils mit
 * tolerierten Aliasnamen), falls vorhanden. Fehlt ein sauberer Toolname, wird
 * KEIN Tool-Block erzeugt (leer statt geraten).
 */
function buildTool(data: Record<string, unknown>): CodexNormalizedRawEvent['tool'] | undefined {
  const name = firstString(data, ['tool_name', 'tool']);
  if (name === undefined || name.trim() === '') {
    return undefined;
  }
  const tool: NonNullable<CodexNormalizedRawEvent['tool']> = { name };
  const useId = asString(data['tool_use_id'])?.trim();
  if (useId !== undefined && useId !== '') {
    tool.use_id = useId;
  }
  const input = firstDefined(data, ['tool_input', 'input', 'arguments']);
  if (input !== undefined) {
    tool.input = input as JsonValue;
  }
  const response = firstDefined(data, ['tool_response', 'tool_output', 'output', 'result']);
  if (response !== undefined) {
    tool.response = response as JsonValue;
  }
  return tool;
}

/** true, wenn `value` ein einfaches JSON-Objekt ist (kein Array, kein null). */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Prüft EINE Ebene (die oberste Payload-Ebene ODER das Response-Objekt) auf ein
 * Misserfolgssignal: `isError` (MCP), `tool_succeeded`, `success` oder `exit_code`.
 */
function indicatesFailure(record: Record<string, unknown>): boolean {
  if (record['isError'] === true) {
    return true;
  }
  if (record['tool_succeeded'] === false || record['success'] === false) {
    return true;
  }
  const exitCode = record['exit_code'];
  return typeof exitCode === 'number' && Number.isFinite(exitCode) && exitCode !== 0;
}

/**
 * Belegt die Antwort von `apply_patch` einen Fehlschlag? Codex stellt dem Text dieses
 * Werkzeugs die Zeile `Exit code: <Zahl>` voran. Bei Shell-Befehlen steht dort die reine
 * Ausgabe des Befehls; sie darf nicht als Exit-Code gelesen werden.
 */
function patchFailed(data: Record<string, unknown>, response: unknown): boolean {
  if (firstString(data, ['tool_name', 'tool']) !== 'apply_patch') return false;
  const kopf = typeof response === 'string' ? /^Exit code: (\d+)/.exec(response) : null;
  return kopf !== null && Number(kopf[1]) !== 0;
}

/**
 * Bestimmt den Ziel-`event_type`. `PostToolUse` wird zu `tool.error`, wenn die Meldung
 * selbst oder die Antwort darin einen Fehlschlag belegt.
 */
function resolveEventType(codexEventName: string, data: Record<string, unknown>): EventType | null {
  if (!Object.prototype.hasOwnProperty.call(CODEX_EVENT_TO_TYPE, codexEventName)) {
    return null;
  }
  const base = CODEX_EVENT_TO_TYPE[codexEventName as MappedCodexEvent];
  if (codexEventName === 'PostToolUse') {
    if (indicatesFailure(data)) {
      return 'tool.error';
    }
    const response = firstDefined(data, ['tool_response', 'tool_output', 'output', 'result']);
    if ((isRecord(response) && indicatesFailure(response)) || patchFailed(data, response)) {
      return 'tool.error';
    }
  }
  return base;
}

/**
 * Übersetzt ein Codex-Command-Hook-Event in ein Rohevent der Ingest-Pipeline.
 *
 * Robustheit ist oberstes Gebot: bei unbrauchbarer Eingabe, unbekanntem oder
 * nicht abgebildetem Event-Namen wird `{ kind: 'ignored', … }` zurückgegeben —
 * NIEMALS ein geworfener Fehler. So kann der Hook-Runner die Session bei
 * Versionsdrift oder Fremd-Events unbeschadet fortsetzen (fail-open beim Logging).
 */
export function normalizeCodexEvent(
  payload: unknown,
  options: CodexNormalizeOptions = {},
): CodexNormalizeResult {
  const parsed = safeParseCodexHookPayload(payload);
  if (!parsed.success) {
    return { kind: 'ignored', codexEvent: '(unlesbar)', reason: parsed.error };
  }
  const { hookEventName, data } = parsed.payload;

  const eventType = resolveEventType(hookEventName, data);
  if (eventType === null) {
    return {
      kind: 'ignored',
      codexEvent: hookEventName,
      reason:
        `Codex-Event »${hookEventName}« wird im Schema 0.1.0 nicht abgebildet und daher nicht ` +
        'aufgezeichnet.',
    };
  }

  const version =
    options.agentVersion ?? firstString(data, ['version', 'codex_version']) ?? 'unknown';
  const model = asString(data['model']);
  const agent: CodexNormalizedRawEvent['agent'] =
    model !== undefined
      ? { name: CODEX_AGENT_NAME, version, model }
      : { name: CODEX_AGENT_NAME, version };

  const sessionId = asString(data['session_id']);
  const turnId = firstString(data, ['turn_id', 'prompt_id']);
  const transcriptPath = firstString(data, ['transcript_path', 'rollout_path']);
  const cwd = asString(data['cwd']);
  const git = extractGit(data['git']);
  const tool = buildTool(data);

  // Inhaltsfelder NUR beim jeweils passenden event_type setzen (Schema-Kopplung).
  let prompt: string | undefined;
  if (eventType === 'prompt.user') {
    prompt = firstString(data, ['prompt', 'user_prompt', 'message', 'text']);
  }
  const message =
    eventType === 'assistant.message' ? asString(data['last_assistant_message']) : undefined;

  const startSource = eventType === 'session.start' ? parseStartSource(data['source']) : undefined;

  const event: CodexNormalizedRawEvent = {
    event_type: eventType,
    agent,
    ...(startSource !== undefined ? { start_source: startSource } : {}),
    ...(sessionId !== undefined ? { session_id: sessionId } : {}),
    ...(turnId !== undefined ? { turn_id: turnId } : {}),
    ...(transcriptPath !== undefined ? { transcript_path: transcriptPath } : {}),
    ...(cwd !== undefined ? { cwd } : {}),
    ...(options.observedAt !== undefined ? { observed_at: options.observedAt } : {}),
    ...(tool !== undefined ? { tool } : {}),
    ...(prompt !== undefined ? { prompt } : {}),
    ...(message !== undefined ? { message } : {}),
    ...(git !== undefined ? { git } : {}),
  };

  return { kind: 'event', codexEvent: hookEventName, event };
}
