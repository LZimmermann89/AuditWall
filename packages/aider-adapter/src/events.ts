/**
 * events.ts — tolerante Zod-Schemas und Parser für das EINZIGE belegte,
 * strukturierte Echtzeit-Event-Format von Aider: die Analytics-JSONL.
 *
 * QUELLE / FORMAT (belegt, verbatim aus offiziellen Aider-Quellen):
 *   - aider/analytics.py, Methode `event()` (append-only, eine Zeile pro Event):
 *       log_entry = {
 *         "event": event_name,
 *         "properties": properties,
 *         "user_id": self.user_id,
 *         "time": int(time.time()),
 *       }
 *       with open(self.logfile, "a") as f:
 *           json.dump(log_entry, f)
 *           f.write("\n")
 *     https://github.com/Aider-AI/aider/blob/main/aider/analytics.py
 *   - Beispielzeilen (verbatim) aus
 *     https://github.com/Aider-AI/aider/blob/main/aider/website/assets/sample-analytics.jsonl :
 *       {"event": "cli session", "properties": {"main_model": "gemini/gemini-2.5-pro",
 *         "weak_model": "gemini/gemini-2.5-flash-lite", "editor_model": "gemini/gemini-2.5-pro",
 *         "edit_format": "diff-fenced"}, "user_id": "c42c4e6b-...", "time": 1755100327}
 *       {"event": "message_send", "properties": {"main_model": "gemini/gemini-2.5-pro",
 *         "edit_format": "ask", "prompt_tokens": 10006, "completion_tokens": 81,
 *         "total_tokens": 10087, "cost": 0.0133175, "total_cost": 0.0133175},
 *         "user_id": "c42c4e6b-...", "time": 1755100406}
 *       {"event": "exit", "properties": {"reason": "Unknown edit format"},
 *         "user_id": "c42c4e6b-...", "time": 1755099880}
 *
 * Aktivierung (offline, ohne Remote-Opt-in): `--analytics-log <datei.jsonl>` schreibt
 * die JSONL lokal — belegt in analytics.py: schreibt, sobald `self.logfile` gesetzt
 * ist (`if not self.mp and not self.ph and not self.logfile: return`). Es ist KEIN
 * Netz nötig.
 *
 * GRENZE: Aider hat KEIN Command-Hook-/
 * Lifecycle-Event-Format (kein Claude/Codex-Äquivalent, kein stdin-JSON pro Event).
 * `properties` enthält ausschließlich Metadaten (Modell, edit_format, Token, Kosten,
 * bool-Flags, exit-`reason`) — KEIN Prompt-Text, KEINE LLM-Antwort, KEIN
 * Shell-Command, KEIN Diff. Aider „never collects your code, chat messages, keys
 * or personal info". Dieses Modul beschreibt nur die Eingangsform; die Abbildung
 * auf das AuditWall-Schema 0.1.0 macht `normalize.ts`.
 *
 * Dieses Modul kennt KEINE normalisierten Event-Typen. Der Discriminator
 * ist das Feld `event`; unbekannte Zusatzfelder werden NIE verworfen und führen
 * NIE zu einem Fehler — AuditWall darf an einer neuen Aider-Version nie zerbrechen.
 */

import { z } from 'zod';

/**
 * Schema einer einzelnen Analytics-JSONL-Zeile. LOSE: nur `event` ist der
 * Pflicht-Discriminator; `properties`/`user_id`/`time` sind optional, damit eine
 * abweichende oder unvollständige Zeile (Versionsdrift, angerissene Tail-Zeile) den
 * Parser nicht scheitern lässt. `properties` wird als offenes Record akzeptiert.
 */
export const aiderAnalyticsEventSchema = z.looseObject({
  event: z.string(),
  properties: z.record(z.string(), z.unknown()).optional(),
  user_id: z.string().optional(),
  time: z.number().optional(),
});

/** Ergebnis eines erfolgreichen Zeilen-Parsings. */
export interface ParsedAiderEvent {
  /** Rohwert des Discriminators (`event`), z. B. `"message_send"`. */
  eventName: string;
  /** Metadaten-Objekt (immer gesetzt; leer, wenn Aider keine lieferte). */
  properties: Record<string, unknown>;
  /** Stabile Aider-Installations-Kennung (NICHT pro Session; kann fehlen). */
  userId?: string;
  /** Unix-Zeit in SEKUNDEN (Aider schreibt `int(time.time())`; kann fehlen). */
  time?: number;
  /** Die validierte (lose geparste) Zeile inklusive unbekannter Zusatzfelder. */
  data: Record<string, unknown>;
}

/** Fehler beim Parsen einer Aider-Analytics-Zeile (deutsche Meldung). */
export class AiderEventParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AiderEventParseError';
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Parst EIN bereits als Objekt vorliegendes Analytics-Event tolerant.
 *
 * Wirft {@link AiderEventParseError} nur, wenn die Eingabe grundsätzlich
 * unbrauchbar ist (kein Objekt oder kein `event`-Name). Unbekannte Event-Namen
 * und Zusatzfelder sind ausdrücklich KEIN Fehler.
 */
export function parseAiderEvent(raw: unknown): ParsedAiderEvent {
  if (!isRecord(raw)) {
    throw new AiderEventParseError(
      'Aider-Analytics-Event ist kein JSON-Objekt. Erwartet wird ein Objekt mit dem Feld »event« ' +
        '(so schreibt aider/analytics.py jede Zeile).',
    );
  }
  const result = aiderAnalyticsEventSchema.safeParse(raw);
  if (!result.success) {
    throw new AiderEventParseError(
      'Aider-Analytics-Event ohne gültiges Feld »event« (String), die Zeile kann nicht ' +
        'zugeordnet werden.',
    );
  }
  const data = result.data as Record<string, unknown>;
  const propsRaw = data['properties'];
  const properties: Record<string, unknown> = isRecord(propsRaw) ? propsRaw : {};
  const userId = typeof data['user_id'] === 'string' ? (data['user_id'] as string) : undefined;
  const time = typeof data['time'] === 'number' ? (data['time'] as number) : undefined;
  return {
    eventName: result.data.event,
    properties,
    ...(userId !== undefined ? { userId } : {}),
    ...(time !== undefined ? { time } : {}),
    data,
  };
}

/**
 * Parst EINE JSONL-Zeile (String). Leere/rein aus Whitespace bestehende Zeilen
 * gelten als „nichts" und liefern `undefined` — kein Fehler (Tailing sieht z. B.
 * die abschließende Leerzeile). Kaputtes JSON wirft {@link AiderEventParseError}.
 */
export function parseAiderJsonlLine(line: string): ParsedAiderEvent | undefined {
  const trimmed = line.trim();
  if (trimmed === '') {
    return undefined;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new AiderEventParseError(
      'Aider-Analytics-Zeile ist kein gültiges JSON. Beim zeilenweisen Tailen kann eine noch nicht ' +
        'vollständig geschriebene Zeile auftreten, der Aufrufer sollte sie überspringen und erneut lesen.',
    );
  }
  return parseAiderEvent(parsed);
}

/** Ergebnis eines toleranten Objekt-Parsings, das nie wirft. */
export type SafeParseAiderEventResult =
  { success: true; event: ParsedAiderEvent } | { success: false; error: string };

/**
 * Wie {@link parseAiderEvent} (Eingabe ist ein bereits geparstes Objekt, KEIN
 * String), wirft aber nie. Der Tail-Runner reicht die Zeilen von
 * {@link parseAiderJsonl} als Objekte hier hinein; `normalize.ts` baut darauf auf.
 */
export function safeParseAiderEvent(raw: unknown): SafeParseAiderEventResult {
  try {
    return { success: true, event: parseAiderEvent(raw) };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { success: false, error: message };
  }
}

/** Ergebnis eines toleranten Zeilen-Parsings, das nie wirft. */
export type SafeParseAiderResult =
  | { success: true; event: ParsedAiderEvent }
  | { success: false; error: string }
  /** Zeile war leer/Whitespace — kein Event, aber auch kein Fehler. */
  | { success: true; event: undefined };

/**
 * Wie {@link parseAiderJsonlLine}, wirft aber nie: bei unbrauchbarer Zeile wird
 * `{ success: false, error }` zurückgegeben. Für einen robusten Tail-Runner, der
 * bei einer angerissenen Zeile nicht die Session gefährden darf (fail-open).
 */
export function safeParseAiderJsonlLine(line: string): SafeParseAiderResult {
  try {
    const event = parseAiderJsonlLine(line);
    return { success: true, event };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { success: false, error: message };
  }
}

/** Ergebnis des mehrzeiligen JSONL-Parsings. */
export interface ParsedAiderJsonl {
  /** Alle erfolgreich geparsten Events in Dateireihenfolge. */
  events: ParsedAiderEvent[];
  /** Zeilennummern (1-basiert) und Meldung der übersprungenen (kaputten) Zeilen. */
  skipped: { line: number; error: string }[];
}

/**
 * Parst einen kompletten JSONL-Text (mehrere Zeilen). Leere Zeilen werden
 * ignoriert, kaputte Zeilen NICHT geworfen, sondern in `skipped` protokolliert —
 * so verarbeitet der Runner eine Datei robust, auch wenn eine einzelne Zeile
 * (z. B. durch Buffering ohne explizites flush) noch unvollständig ist.
 */
export function parseAiderJsonl(text: string): ParsedAiderJsonl {
  const events: ParsedAiderEvent[] = [];
  const skipped: { line: number; error: string }[] = [];
  const zeilen = text.split('\n');
  for (let i = 0; i < zeilen.length; i += 1) {
    const roh = zeilen[i] ?? '';
    const result = safeParseAiderJsonlLine(roh);
    if (result.success) {
      if (result.event !== undefined) {
        events.push(result.event);
      }
      continue;
    }
    skipped.push({ line: i + 1, error: result.error });
  }
  return { events, skipped };
}
