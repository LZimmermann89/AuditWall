/**
 * normalize.ts — Übersetzung eines Aider-Analytics-Events (eine JSONL-Zeile) in
 * ein *Rohevent* im Format der bestehenden Ingest-Pipeline (`auditwall
 * ingest`/`hook`, `packages/cli/src/raw-event.ts`) — DIESELBE Pipeline wie beim
 * Claude- und Codex-Adapter. Redaction, Hash-Kette, Policy und Explainer werden
 * vollständig wiederverwendet; dieser Normalizer erzeugt nur die Eingabe.
 *
 * WICHTIG — Feldnamen der Ingest-Pipeline: Inhaltsfelder liest die Pipeline unter
 * `prompt` bzw. `message` (intern → `prompt_text`/`message_text`). Aider liefert
 * KEINE Inhalte (siehe unten), daher setzt dieser Normalizer diese Felder NIE.
 *
 * GRENZEN — Aider liefert DEUTLICH weniger als
 * Claude UND weniger als selbst der Codex-Adapter. Es gibt KEIN
 * Command-Hook-/Lifecycle-Event mit Payload; die einzige belegte strukturierte
 * Echtzeitquelle ist die Analytics-JSONL, und deren `properties` enthält NUR
 * Metadaten (Modell/Token/Kosten/edit_format/Flags/exit-`reason`).
 *
 *   | Aider-Analytics-Event | event_type        | Anmerkung |
 *   | --------------------- | ----------------- | --------- |
 *   | cli session           | session.start     | main_model als Modellkennung; WANN Session begann |
 *   | message_send          | assistant.message | belegt DASS/WANN ein Modell-Turn abgeschlossen wurde + Modell — OHNE Antworttext |
 *   | exit                  | session.end       | finalisiert die Session (reason ohne Schema-Feld → verworfen) |
 *
 * NICHT abgebildet, weil Aider es NICHT liefert — hier wird NICHTS erfunden:
 *   - prompt.user  (kein Prompt-Text in der Analytics-JSONL),
 *   - tool.pre/tool.post/tool.error (kein Tool-/Shell-Command, kein Diff; `command_*`-
 *     Events tragen leere `properties` und keinen Command/kein Tool-Ergebnis),
 *   - approval.* / subagent.* / task.* (keine solchen Events),
 *   - `message_send_starting` (nur die inhaltslose Vor-Hälfte eines Modell-Turns;
 *     würde message_send doppeln und trägt keinen Schema-relevanten Inhalt).
 *
 * WARUM message_send → assistant.message (und NICHT prompt.user): `message_send`
 * wird in aider je Modell-Roundtrip NACH der Antwort mit Token-/Kosten-Accounting
 * geschrieben (auch bei internen Reflection-Loops) — es belegt, dass das Modell
 * geantwortet hat, nicht dass ein Nutzer etwas eingab. Ein Prompt-Text liegt
 * nicht vor; das Feld bleibt leer.
 *
 * Nicht abgebildete oder unbekannte Event-Namen werden sauber ignoriert
 * (`{ kind: 'ignored' }`) — NIE mit einem Absturz (fail-open beim Logging).
 */

import type { EventType, JsonValue, RiskLevel } from '@auditwall/audit-store';

import { safeParseAiderEvent } from './events.js';

/**
 * Mapping-Tabelle: Aider-Analytics-Event → normalisierter `event_type`
 * (Schema 0.1.0). KLEIN — belegte, eindeutige Lifecycle-Beacons.
 */
export const AIDER_EVENT_TO_TYPE = {
  'cli session': 'session.start',
  message_send: 'assistant.message',
  exit: 'session.end',
} as const satisfies Record<string, EventType>;

/** Aider-Analytics-Events, die auf ein normalisiertes Event abgebildet werden. */
export type MappedAiderEvent = keyof typeof AIDER_EVENT_TO_TYPE;

/** Agent-Kennung des Aider-Adapters im Rohevent. */
export const AIDER_AGENT_NAME = 'aider';

/** Git-Kontext im Rohevent (best effort; von der Ingest-Pipeline redigiert). */
export interface AiderNormalizedGit {
  repo_root?: string;
  branch?: string;
  head_before?: string;
  head_after?: string;
  diff_ref?: string;
}

/**
 * Rohevent im Format der Ingest-Pipeline. Inhalte wären hier noch UNREDIGIERT —
 * Aider liefert jedoch keine Inhalte, daher bleiben `prompt`/`message`/`tool` leer.
 *
 * Strukturgleich mit dem Rohevent des Codex-/Claude-Adapters, damit `packages/cli`
 * dieselbe Ingest-Logik ohne Sonderpfade wiederverwenden kann — einziger
 * inhaltlicher Unterschied ist `agent.name = 'aider'`.
 */
export interface AiderNormalizedRawEvent {
  event_type: EventType;
  agent: { name: typeof AIDER_AGENT_NAME; version: string; model?: string };
  session_id?: string;
  turn_id?: string;
  transcript_path?: string;
  cwd?: string;
  observed_at?: string;
  duration_ms?: number;
  tool?: { name: string; input?: JsonValue; response?: JsonValue };
  /** Wire-Schlüssel `prompt` (nur bei event_type `prompt.user`) — von Aider NIE gesetzt. */
  prompt?: string;
  /** Wire-Schlüssel `message` (nur bei event_type `assistant.message`) — von Aider NIE gesetzt. */
  message?: string;
  git?: AiderNormalizedGit;
  risk?: { score: number; level: RiskLevel; signals: string[] };
}

/** Ergebnis der Normalisierung: entweder ein Rohevent oder eine Ignorier-Notiz. */
export type AiderNormalizeResult =
  | { kind: 'event'; aiderEvent: string; event: AiderNormalizedRawEvent }
  | { kind: 'ignored'; aiderEvent: string; reason: string };

/** Optionen der Normalisierung (Injektionen des Tail-Runners für Determinismus/Testbarkeit). */
export interface AiderNormalizeOptions {
  /**
   * Beobachtungszeitpunkt (ISO 8601 UTC). Überschreibt den aus `time` abgeleiteten
   * Wert. Default: aus dem Analytics-Feld `time` (Sekunden) abgeleitet; fehlt auch
   * das, setzt die Ingest-Pipeline den Zeitpunkt.
   */
  observedAt?: string;
  /** Bekannte Aider-Version (z. B. aus der Umgebung). Default: „unknown" (Analytics trägt keine). */
  agentVersion?: string;
  /**
   * Vom Tail-Runner vergebene Session-Kennung. Aider-Analytics enthält KEINE
   * Session-ID (`user_id` ist eine stabile Installations-Kennung, KEINE Session-ID
   * — sie wird daher NICHT als session_id verwendet). Ohne Injektion bleibt
   * session_id leer.
   */
  sessionId?: string;
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

/** Erstes gesetztes String-Feld aus einer Alias-Liste (best effort). */
function firstString(
  props: Record<string, unknown>,
  felder: readonly string[],
): string | undefined {
  for (const feld of felder) {
    const wert = asString(props[feld]);
    if (wert !== undefined && wert.trim() !== '') {
      return wert;
    }
  }
  return undefined;
}

/**
 * Wandelt Aiders Unix-Zeit (`int(time.time())`, Sekunden) in einen ISO-8601-UTC-
 * Zeitstempel um. Ungültige/negative/nicht endliche Werte ergeben `undefined`
 * (leer statt geraten).
 */
export function aiderTimeToIso(time: unknown): string | undefined {
  if (typeof time !== 'number' || !Number.isFinite(time) || time < 0) {
    return undefined;
  }
  const ms = Math.round(time * 1000);
  const iso = new Date(ms).toISOString();
  return iso;
}

/**
 * Bestimmt den Ziel-`event_type`. Aider kennt (anders als Codex) keine
 * Erfolg/Misserfolg-Verzweigung im Analytics-Event — die Abbildung ist direkt.
 */
function resolveEventType(aiderEventName: string): EventType | null {
  if (!Object.prototype.hasOwnProperty.call(AIDER_EVENT_TO_TYPE, aiderEventName)) {
    return null;
  }
  return AIDER_EVENT_TO_TYPE[aiderEventName as MappedAiderEvent];
}

/**
 * Übersetzt ein Aider-Analytics-Event in ein Rohevent der Ingest-Pipeline.
 *
 * Robustheit ist oberstes Gebot: bei unbrauchbarer Eingabe, unbekanntem oder
 * nicht abgebildetem Event-Namen wird `{ kind: 'ignored', … }` zurückgegeben —
 * NIEMALS ein geworfener Fehler. So kann der Tail-Runner die Session bei
 * Versionsdrift oder Fremd-Events unbeschadet fortsetzen (fail-open beim Logging).
 *
 * Akzeptiert entweder ein bereits geparstes Objekt (eine Analytics-Zeile als
 * JS-Objekt) — der Tail-Runner reicht die Zeilen von {@link parseAiderJsonl}
 * einzeln hier hinein.
 */
export function normalizeAiderEvent(
  payload: unknown,
  options: AiderNormalizeOptions = {},
): AiderNormalizeResult {
  const parsed = safeParseAiderEvent(payload);
  if (!parsed.success) {
    return { kind: 'ignored', aiderEvent: '(unlesbar)', reason: parsed.error };
  }
  const { eventName, properties, time } = parsed.event;

  const eventType = resolveEventType(eventName);
  if (eventType === null) {
    return {
      kind: 'ignored',
      aiderEvent: eventName,
      reason:
        `Aider-Analytics-Event »${eventName}« wird im Schema 0.1.0 nicht abgebildet und daher nicht ` +
        'aufgezeichnet (die Analytics-JSONL liefert nur Metadaten-Beacons, keinen Inhalt).',
    };
  }

  const version = options.agentVersion ?? 'unknown';
  // Modellkennung: aider führt sie in cli session / message_send als main_model
  // (Alias `model`, best effort). Fehlt sie, wird sie NICHT erfunden.
  const model = firstString(properties, ['main_model', 'model']);
  const agent: AiderNormalizedRawEvent['agent'] =
    model !== undefined
      ? { name: AIDER_AGENT_NAME, version, model }
      : { name: AIDER_AGENT_NAME, version };

  // Beobachtungszeitpunkt: Option gewinnt, sonst aus dem Analytics-`time` (Sekunden).
  const observedAt = options.observedAt ?? aiderTimeToIso(time);

  const event: AiderNormalizedRawEvent = {
    event_type: eventType,
    agent,
    ...(options.sessionId !== undefined ? { session_id: options.sessionId } : {}),
    ...(observedAt !== undefined ? { observed_at: observedAt } : {}),
  };

  return { kind: 'event', aiderEvent: eventName, event };
}
