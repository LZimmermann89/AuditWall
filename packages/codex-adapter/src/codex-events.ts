/**
 * codex-events.ts — tolerante Zod-Schemas und Parser für die JSON-Payloads der
 * Codex-Command-Hooks.
 *
 * Feldnamen nach https://developers.openai.com/codex/hooks und den Schemas im
 * Quelltext von Codex CLI 0.172.0 (`codex-rs/hooks/schema/generated`), abgerufen am
 * 26.12.2026. Codex übergibt jedes Ereignis als JSON über stdin.
 *
 * Alle Felder sind freiwillig, und ältere Namen (`event`, `input`, `tool_output` …)
 * gelten weiter: Eine neue oder alte Codex-Fassung darf die Aufzeichnung nie
 * abbrechen. Was fehlt, bleibt leer. Unbekannte Felder werden nicht verworfen.
 *
 * Dieses Modul kennt KEINE normalisierten Event-Typen — es beschreibt
 * ausschließlich die Eingangsform der Codex-Hooks. Die Abbildung auf das
 * AuditWall-Schema 0.1.0 macht `normalize.ts`.
 */

import { z } from 'zod';

/**
 * Gemeinsame Felder der Codex-Hook-Events. Alle optional, damit ein fehlendes
 * Feld (Versionsdrift) den Parser nicht scheitern lässt. `hook_event_name` ist
 * der bevorzugte Discriminator; `event`/`event_name` sind tolerierte Aliasse.
 */
const commonShape = {
  hook_event_name: z.string().optional(),
  event: z.string().optional(),
  event_name: z.string().optional(),
  session_id: z.string().optional(),
  turn_id: z.string().optional(),
  prompt_id: z.string().optional(),
  cwd: z.string().optional(),
  /** Pfad zur Mitschrift; `null`, wenn Codex keine schreibt. */
  transcript_path: z.string().nullish(),
  rollout_path: z.string().optional(),
  model: z.string().optional(),
  version: z.string().optional(),
  codex_version: z.string().optional(),
} as const;

/** `SessionStart`: Beginn einer Codex-Session (Modellkennung, cwd). */
export const codexSessionStartSchema = z.looseObject({
  ...commonShape,
  source: z.string().optional(),
});

/** `SessionEnd`: Ende einer Codex-Session (optionaler Grund). */
export const codexSessionEndSchema = z.looseObject({
  ...commonShape,
  reason: z.string().optional(),
});

/**
 * `UserPromptSubmit`: eingereichter User-Prompt. Feldname versionsabhängig —
 * `prompt`, `user_prompt`, `message` oder `text` werden akzeptiert.
 */
export const codexUserPromptSchema = z.looseObject({
  ...commonShape,
  prompt: z.string().optional(),
  user_prompt: z.string().optional(),
  message: z.string().optional(),
  text: z.string().optional(),
});

/**
 * `PreToolUse`: Tool-Call VOR Ausführung (nur Eingaben). Codex meldet Shell-Befehle als
 * `Bash`, dazu `apply_patch`, MCP-Werkzeuge und lokale Funktionswerkzeuge. Vom Anbieter
 * ausgeführte Werkzeuge wie die Websuche erscheinen nicht.
 */
export const codexPreToolUseSchema = z.looseObject({
  ...commonShape,
  tool_name: z.string().optional(),
  tool: z.string().optional(),
  tool_use_id: z.string().optional(),
  tool_input: z.unknown().optional(),
  input: z.unknown().optional(),
  arguments: z.unknown().optional(),
});

/**
 * `PermissionRequest`: Codex bittet den Nutzer um Freigabe. Eine Aufrufkennung und die
 * spätere Antwort des Nutzers stehen nicht darin.
 */
export const codexPermissionRequestSchema = z.looseObject({
  ...commonShape,
  tool_name: z.string().optional(),
  tool_input: z.unknown().optional(),
});

/** `Stop` und `SubagentStop`: Ende eines Zugs samt der letzten sichtbaren Antwort. */
export const codexStopSchema = z.looseObject({
  ...commonShape,
  last_assistant_message: z.string().nullish(),
});

/**
 * `PostToolUse`: Tool-Call NACH Ausführung samt Antwort. Der Hook beobachtet nur und
 * macht nichts rückgängig. Woran ein Fehlschlag zu erkennen ist, steht in normalize.ts.
 */
export const codexPostToolUseSchema = z.looseObject({
  ...commonShape,
  tool_name: z.string().optional(),
  tool: z.string().optional(),
  tool_use_id: z.string().optional(),
  tool_input: z.unknown().optional(),
  input: z.unknown().optional(),
  arguments: z.unknown().optional(),
  tool_response: z.unknown().optional(),
  tool_output: z.unknown().optional(),
  output: z.unknown().optional(),
  result: z.unknown().optional(),
  tool_succeeded: z.boolean().optional(),
  success: z.boolean().optional(),
  exit_code: z.number().optional(),
});

/**
 * Generisches, maximal tolerantes Schema für alle nicht eigens modellierten
 * (oder neu hinzugekommenen) Codex-Events — nimmt jedes Objekt an, ohne Felder
 * zu verwerfen.
 */
export const genericCodexEventSchema = z.looseObject({ ...commonShape });

/**
 * Registry: Codex-Hook-Event-Name → passendes Schema. Nur Namen, für die es ein
 * spezialisiertes Schema gibt; alle anderen laufen über
 * {@link genericCodexEventSchema}.
 */
export const CODEX_HOOK_EVENT_SCHEMAS = {
  SessionStart: codexSessionStartSchema,
  SessionEnd: codexSessionEndSchema,
  UserPromptSubmit: codexUserPromptSchema,
  PreToolUse: codexPreToolUseSchema,
  PermissionRequest: codexPermissionRequestSchema,
  PostToolUse: codexPostToolUseSchema,
  Stop: codexStopSchema,
  SubagentStop: codexStopSchema,
} as const;

/** Namen der Codex-Hook-Events, für die ein spezialisiertes Schema existiert. */
export const KNOWN_CODEX_HOOK_EVENTS = Object.keys(
  CODEX_HOOK_EVENT_SCHEMAS,
) as (keyof typeof CODEX_HOOK_EVENT_SCHEMAS)[];

/** Name eines Codex-Hook-Events mit spezialisiertem Schema. */
export type KnownCodexHookEvent = keyof typeof CODEX_HOOK_EVENT_SCHEMAS;

/** Ergebnis eines erfolgreichen Payload-Parsings. */
export interface ParsedCodexPayload {
  /** Rohwert des Discriminators (kann auch ein unbekannter Name sein). */
  hookEventName: string;
  /** true, wenn für den Event-Namen ein spezialisiertes Schema existiert. */
  known: boolean;
  /** Das validierte (lose geparste) Payload-Objekt inklusive Zusatzfelder. */
  data: Record<string, unknown>;
}

/** Fehler beim Parsen einer Codex-Hook-Payload (deutsche Meldung). */
export class CodexEventParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CodexEventParseError';
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Ermittelt den Event-Namen aus der Payload: bevorzugt `hook_event_name`
 * (Claude-kompatibel), sonst die tolerierten Aliasse `event`/`event_name`.
 */
export function resolveCodexEventName(raw: Record<string, unknown>): string | undefined {
  for (const feld of ['hook_event_name', 'event', 'event_name'] as const) {
    const wert = raw[feld];
    if (typeof wert === 'string' && wert.trim() !== '') {
      return wert;
    }
  }
  return undefined;
}

/**
 * Liefert das passende Schema für einen Event-Namen — spezialisiert, falls
 * vorhanden, sonst das generische Schema.
 */
export function schemaForCodexEvent(
  name: string,
): (typeof CODEX_HOOK_EVENT_SCHEMAS)[KnownCodexHookEvent] | typeof genericCodexEventSchema {
  if (Object.prototype.hasOwnProperty.call(CODEX_HOOK_EVENT_SCHEMAS, name)) {
    return CODEX_HOOK_EVENT_SCHEMAS[name as KnownCodexHookEvent];
  }
  return genericCodexEventSchema;
}

/**
 * Parst eine Codex-Hook-Payload tolerant.
 *
 * Wirft {@link CodexEventParseError} nur, wenn die Eingabe grundsätzlich
 * unbrauchbar ist (kein JSON-Objekt oder kein erkennbarer Event-Name).
 * Unbekannte Event-Namen und Zusatzfelder sind ausdrücklich KEIN Fehler.
 */
export function parseCodexHookPayload(raw: unknown): ParsedCodexPayload {
  if (!isRecord(raw)) {
    throw new CodexEventParseError(
      'Codex-Hook-Payload ist kein JSON-Objekt. Erwartet wird ein Objekt mit dem Feld ' +
        '»hook_event_name« (oder »event«/»event_name«).',
    );
  }
  const name = resolveCodexEventName(raw);
  if (name === undefined) {
    throw new CodexEventParseError(
      'Codex-Hook-Payload ohne erkennbaren Event-Namen (»hook_event_name«/»event«/»event_name«): ' +
        'das Event kann nicht zugeordnet werden.',
    );
  }
  const known = Object.prototype.hasOwnProperty.call(CODEX_HOOK_EVENT_SCHEMAS, name);
  const schema = schemaForCodexEvent(name);
  const result = schema.safeParse(raw);
  // Bei einem (unerwarteten) Validierungsfehler NICHT werfen: das lose Schema
  // lässt praktisch alles zu; im Zweifel geben wir die Rohdaten unverändert
  // zurück, statt die Session zu gefährden.
  const data = result.success ? (result.data as Record<string, unknown>) : raw;
  return { hookEventName: name, known, data };
}

/** Ergebnis eines toleranten Parsings, das nie wirft. */
export type SafeParseCodexPayloadResult =
  { success: true; payload: ParsedCodexPayload } | { success: false; error: string };

/**
 * Wie {@link parseCodexHookPayload}, wirft aber nie: bei fundamental
 * unbrauchbarer Eingabe wird `{ success: false, error }` zurückgegeben.
 */
export function safeParseCodexHookPayload(raw: unknown): SafeParseCodexPayloadResult {
  try {
    return { success: true, payload: parseCodexHookPayload(raw) };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { success: false, error: message };
  }
}
