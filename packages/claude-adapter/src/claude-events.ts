/**
 * Zod-Schemas und tolerante Parser für die JSON-Payloads der Claude-Code-Hooks.
 *
 * Claude Code übergibt Command-Hooks ihr Event als JSON über stdin. Die
 * Feldnamen stammen aus der offiziellen Hook-Referenz
 * (https://code.claude.com/docs/en/hooks, abgerufen 2026-07). Gemeinsame Felder
 * aller Events: `session_id`, `transcript_path`, `cwd`, `hook_event_name`,
 * `permission_mode`, `prompt_id`; je nach Event zusätzlich `tool_name`,
 * `tool_input`, `tool_response`, `tool_succeeded`, `prompt`, `source`, `model`,
 * `last_assistant_message`, `agent_type` u. a.
 *
 * WICHTIG — Versionsdrift-Toleranz: Die Schemas
 * sind *lose* (`z.looseObject`) und halten fast alle Felder optional.
 * Unbekannte Zusatzfelder werden NICHT verworfen und führen NIE zu einem Fehler
 * — AuditWall darf an einer neuen Claude-Version niemals zerbrechen. Fehlt ein
 * erwartetes Feld, fällt der Normalizer auf einen sicheren Default zurück, statt
 * zu werfen (siehe normalize.ts).
 *
 * Dieses Modul kennt KEINE normalisierten Event-Typen — es beschreibt
 * ausschließlich die Eingangsform der Claude-Hooks. Die Abbildung auf das
 * AuditWall-Schema 0.1.0 macht `normalize.ts`.
 */

import { z } from 'zod';

/**
 * Gemeinsame Felder aller Claude-Hook-Events. Alle optional gehalten, damit ein
 * fehlendes Feld (Versionsdrift) den Parser nicht scheitern lässt.
 */
const commonShape = {
  session_id: z.string().optional(),
  /** Pro-Turn-UUID (ab Claude Code v2.1.196+); im Auditor → `session.turn_id`. */
  prompt_id: z.string().optional(),
  transcript_path: z.string().optional(),
  cwd: z.string().optional(),
  permission_mode: z.string().optional(),
  hook_event_name: z.string().optional(),
  /** Nur im Subagenten-Kontext gesetzt. */
  agent_id: z.string().optional(),
  agent_type: z.string().optional(),
} as const;

/** `SessionStart`: Beginn einer Session (source, Modellkennung). */
export const sessionStartSchema = z.looseObject({
  ...commonShape,
  source: z.string().optional(),
  model: z.string().optional(),
  session_title: z.string().optional(),
});

/** `SessionEnd`: Ende einer Session (optionaler Grund). */
export const sessionEndSchema = z.looseObject({
  ...commonShape,
  reason: z.string().optional(),
});

/** `UserPromptSubmit`: eingereichter User-Prompt. */
export const userPromptSubmitSchema = z.looseObject({
  ...commonShape,
  prompt: z.string().optional(),
});

/**
 * `MessageDisplay`: sichtbar angezeigte Assistant-Antwort. Das genaue Feld ist
 * versionsabhängig — wir akzeptieren `message`, `text` und `content` (String,
 * `{text}` oder ein Array von Content-Blöcken) und extrahieren daraus Text.
 */
export const messageDisplaySchema = z.looseObject({
  ...commonShape,
  message: z.unknown().optional(),
  text: z.string().optional(),
  content: z.unknown().optional(),
});

/** `Stop` / `SubagentStop`: liefert die finale sichtbare Assistant-Antwort des Turns. */
export const stopSchema = z.looseObject({
  ...commonShape,
  last_assistant_message: z.string().optional(),
});

/** `PreToolUse`: Tool-Call VOR Ausführung (nur Eingaben). */
export const preToolUseSchema = z.looseObject({
  ...commonShape,
  tool_name: z.string().optional(),
  tool_input: z.unknown().optional(),
});

/**
 * `PostToolUse` / `PostToolUseFailure`: Tool-Call NACH Ausführung
 * (inkl. Antwort und Erfolgskennung).
 */
export const postToolUseSchema = z.looseObject({
  ...commonShape,
  tool_name: z.string().optional(),
  tool_input: z.unknown().optional(),
  tool_response: z.unknown().optional(),
  tool_succeeded: z.boolean().optional(),
});

/**
 * `PermissionRequest`: Claude Code braucht eine Entscheidung über die Freigabe. Der
 * Ausgang steht nicht im Eingang, eine `tool_use_id` auch nicht. Lehnt eine Person
 * im Dialog ab, läuft danach kein weiterer Hook.
 */
export const permissionRequestSchema = z.looseObject({
  ...commonShape,
  tool_name: z.string().optional(),
  tool_input: z.unknown().optional(),
});

/**
 * `PermissionDenied`: Der Auto-Modus hat einen Aufruf abgelehnt. Nur dieses Event
 * belegt eine Ablehnung; `reason` nennt den Grund.
 */
export const permissionDeniedSchema = z.looseObject({
  ...commonShape,
  tool_name: z.string().optional(),
  tool_input: z.unknown().optional(),
  tool_use_id: z.string().optional(),
  reason: z.string().optional(),
});

/** `SubagentStart`: ein Subagent wurde gestartet (Typ des Subagenten). */
export const subagentStartSchema = z.looseObject({
  ...commonShape,
  agent_type: z.string().optional(),
});

/** `TaskCreated` / `TaskCompleted`: Plan-/Approval-Schritte. */
export const taskSchema = z.looseObject({
  ...commonShape,
  task_id: z.string().optional(),
  description: z.string().optional(),
  status: z.string().optional(),
});

/** `FileChanged`: eine beobachtete Dateiänderung. */
export const fileChangedSchema = z.looseObject({
  ...commonShape,
  file_path: z.string().optional(),
});

/** `PreCompact` / `PostCompact`: Kontext-Kompaktierung. */
export const compactSchema = z.looseObject({
  ...commonShape,
  trigger: z.string().optional(),
});

/**
 * Generisches, maximal tolerantes Schema für alle nicht eigens modellierten
 * (oder neu hinzugekommenen) Events — nimmt jedes Objekt an, ohne Felder zu
 * verwerfen.
 */
export const genericClaudeEventSchema = z.looseObject({ ...commonShape });

/**
 * Registry: Claude-Hook-Event-Name → passendes Schema. Nur Namen, für die es ein
 * spezialisiertes Schema gibt; alle anderen laufen über {@link genericClaudeEventSchema}.
 */
export const CLAUDE_HOOK_EVENT_SCHEMAS = {
  SessionStart: sessionStartSchema,
  SessionEnd: sessionEndSchema,
  UserPromptSubmit: userPromptSubmitSchema,
  MessageDisplay: messageDisplaySchema,
  Stop: stopSchema,
  SubagentStop: stopSchema,
  PreToolUse: preToolUseSchema,
  PostToolUse: postToolUseSchema,
  PostToolUseFailure: postToolUseSchema,
  PermissionRequest: permissionRequestSchema,
  PermissionDenied: permissionDeniedSchema,
  SubagentStart: subagentStartSchema,
  TaskCreated: taskSchema,
  TaskCompleted: taskSchema,
  FileChanged: fileChangedSchema,
  PreCompact: compactSchema,
  PostCompact: compactSchema,
} as const;

/** Namen der Claude-Hook-Events, für die ein spezialisiertes Schema existiert. */
export const KNOWN_CLAUDE_HOOK_EVENTS = Object.keys(
  CLAUDE_HOOK_EVENT_SCHEMAS,
) as (keyof typeof CLAUDE_HOOK_EVENT_SCHEMAS)[];

/** Name eines Claude-Hook-Events mit spezialisiertem Schema. */
export type KnownClaudeHookEvent = keyof typeof CLAUDE_HOOK_EVENT_SCHEMAS;

/** Ergebnis eines erfolgreichen Payload-Parsings. */
export interface ParsedClaudePayload {
  /** Rohwert von `hook_event_name` (kann auch ein unbekannter Name sein). */
  hookEventName: string;
  /** true, wenn für den Event-Namen ein spezialisiertes Schema existiert. */
  known: boolean;
  /** Das validierte (lose geparste) Payload-Objekt inklusive Zusatzfelder. */
  data: Record<string, unknown>;
}

/** Fehler beim Parsen einer Claude-Hook-Payload (deutsche Meldung). */
export class ClaudeEventParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ClaudeEventParseError';
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Liefert das passende Schema für einen Event-Namen — spezialisiert, falls
 * vorhanden, sonst das generische Schema.
 */
export function schemaForClaudeEvent(
  name: string,
): (typeof CLAUDE_HOOK_EVENT_SCHEMAS)[KnownClaudeHookEvent] | typeof genericClaudeEventSchema {
  if (Object.prototype.hasOwnProperty.call(CLAUDE_HOOK_EVENT_SCHEMAS, name)) {
    return CLAUDE_HOOK_EVENT_SCHEMAS[name as KnownClaudeHookEvent];
  }
  return genericClaudeEventSchema;
}

/**
 * Parst eine Claude-Hook-Payload tolerant.
 *
 * Wirft {@link ClaudeEventParseError} nur, wenn die Eingabe grundsätzlich
 * unbrauchbar ist (kein JSON-Objekt oder fehlender `hook_event_name`).
 * Unbekannte Event-Namen und Zusatzfelder sind ausdrücklich KEIN Fehler.
 */
export function parseClaudeHookPayload(raw: unknown): ParsedClaudePayload {
  if (!isRecord(raw)) {
    throw new ClaudeEventParseError(
      'Claude-Hook-Payload ist kein JSON-Objekt. Erwartet wird ein Objekt mit dem Feld ' +
        '»hook_event_name«.',
    );
  }
  const name = raw['hook_event_name'];
  if (typeof name !== 'string' || name.trim() === '') {
    throw new ClaudeEventParseError(
      'Claude-Hook-Payload ohne gültiges Feld »hook_event_name«, das Event kann nicht ' +
        'zugeordnet werden.',
    );
  }
  const known = Object.prototype.hasOwnProperty.call(CLAUDE_HOOK_EVENT_SCHEMAS, name);
  const schema = schemaForClaudeEvent(name);
  const result = schema.safeParse(raw);
  // Bei einem (unerwarteten) Validierungsfehler NICHT werfen: das lose Schema
  // lässt praktisch alles zu; im Zweifel geben wir die Rohdaten unverändert
  // zurück, statt die Session zu gefährden.
  const data = result.success ? (result.data as Record<string, unknown>) : raw;
  return { hookEventName: name, known, data };
}

/** Ergebnis eines toleranten Parsings, das nie wirft. */
export type SafeParseClaudePayloadResult =
  { success: true; payload: ParsedClaudePayload } | { success: false; error: string };

/**
 * Wie {@link parseClaudeHookPayload}, wirft aber nie: bei fundamental
 * unbrauchbarer Eingabe wird `{ success: false, error }` zurückgegeben.
 */
export function safeParseClaudeHookPayload(raw: unknown): SafeParseClaudePayloadResult {
  try {
    return { success: true, payload: parseClaudeHookPayload(raw) };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { success: false, error: message };
  }
}
