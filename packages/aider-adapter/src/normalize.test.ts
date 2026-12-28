import { EVENT_TYPES, parseEventInput } from '@auditwall/audit-store';
import { describe, expect, it } from 'vitest';

import {
  AIDER_EVENT_TO_TYPE,
  aiderTimeToIso,
  normalizeAiderEvent,
  type AiderNormalizedRawEvent,
  type AiderNormalizeResult,
} from './normalize.js';

/**
 * ECHTE, verbatim übernommene Analytics-Objekte (aus sample-analytics.jsonl,
 * user_id gekürzt). Sie sind die einzige belegte strukturierte Echtzeitquelle.
 */
const CLI_SESSION = {
  event: 'cli session',
  properties: {
    main_model: 'gemini/gemini-2.5-pro',
    weak_model: 'gemini/gemini-2.5-flash-lite',
    editor_model: 'gemini/gemini-2.5-pro',
    edit_format: 'diff-fenced',
  },
  user_id: 'c42c4e6b-f054-44d7-ae1f-6726cc41da88',
  time: 1755100327,
};
const MESSAGE_SEND = {
  event: 'message_send',
  properties: {
    main_model: 'gemini/gemini-2.5-pro',
    edit_format: 'ask',
    prompt_tokens: 10006,
    completion_tokens: 81,
    total_tokens: 10087,
    cost: 0.0133175,
    total_cost: 0.0133175,
  },
  user_id: 'c42c4e6b-f054-44d7-ae1f-6726cc41da88',
  time: 1755100406,
};
const EXIT = {
  event: 'exit',
  properties: { reason: 'Unknown edit format' },
  user_id: 'c42c4e6b-f054-44d7-ae1f-6726cc41da88',
  time: 1755099880,
};

/** Verlangt ein Event-Resultat und liefert es (schlägt sonst den Test fehl). */
function asEvent(result: AiderNormalizeResult) {
  if (result.kind !== 'event') {
    throw new Error(`Erwartet: Event, erhalten: ignored (${result.reason})`);
  }
  return result.event;
}

describe('AIDER_EVENT_TO_TYPE', () => {
  it('bildet nur auf gültige Event-Typen des Schemas 0.1.0 ab', () => {
    for (const type of Object.values(AIDER_EVENT_TO_TYPE)) {
      expect(EVENT_TYPES).toContain(type);
    }
  });

  it('deckt bewusst NUR die drei belegten Lifecycle-Beacons ab (ehrliche Grenze)', () => {
    expect(Object.keys(AIDER_EVENT_TO_TYPE).sort()).toEqual([
      'cli session',
      'exit',
      'message_send',
    ]);
  });
});

describe('aiderTimeToIso', () => {
  it('wandelt Unix-Sekunden in ISO-8601-UTC um', () => {
    expect(aiderTimeToIso(1755100327)).toBe('2025-08-13T15:52:07.000Z');
  });

  it('liefert undefined für ungültige/negative/nicht-Zahl-Werte', () => {
    expect(aiderTimeToIso(-1)).toBeUndefined();
    expect(aiderTimeToIso(Number.NaN)).toBeUndefined();
    expect(aiderTimeToIso('x')).toBeUndefined();
    expect(aiderTimeToIso(undefined)).toBeUndefined();
  });
});

describe('normalizeAiderEvent: Event-Mapping', () => {
  it('cli session → session.start mit main_model als Modellkennung', () => {
    const event = asEvent(normalizeAiderEvent(CLI_SESSION));
    expect(event.event_type).toBe('session.start');
    expect(event.agent.name).toBe('aider');
    expect(event.agent.model).toBe('gemini/gemini-2.5-pro');
  });

  it('message_send → assistant.message (ohne Antworttext) mit Modellkennung', () => {
    const event = asEvent(normalizeAiderEvent(MESSAGE_SEND));
    expect(event.event_type).toBe('assistant.message');
    expect(event.agent.model).toBe('gemini/gemini-2.5-pro');
    // EHRLICH: Analytics trägt keinen Antworttext → message bleibt leer.
    expect(event.message).toBeUndefined();
  });

  it('exit → session.end', () => {
    const event = asEvent(normalizeAiderEvent(EXIT));
    expect(event.event_type).toBe('session.end');
  });
});

describe('normalizeAiderEvent: observed_at aus dem time-Feld', () => {
  it('leitet observed_at aus dem Analytics-time (Sekunden) ab', () => {
    const event = asEvent(normalizeAiderEvent(CLI_SESSION));
    expect(event.observed_at).toBe('2025-08-13T15:52:07.000Z');
  });

  it('lässt observed_at sich per Option überschreiben', () => {
    const event = asEvent(
      normalizeAiderEvent(CLI_SESSION, { observedAt: '2026-07-16T10:00:00.000Z' }),
    );
    expect(event.observed_at).toBe('2026-07-16T10:00:00.000Z');
  });

  it('lässt observed_at weg, wenn weder time noch Option vorliegen', () => {
    const event = asEvent(normalizeAiderEvent({ event: 'exit' }));
    expect(event.observed_at).toBeUndefined();
  });
});

describe('normalizeAiderEvent: agent/session ehrlich', () => {
  it('agent.version = "unknown", solange keine Version injiziert wird', () => {
    expect(asEvent(normalizeAiderEvent(EXIT)).agent.version).toBe('unknown');
  });

  it('übernimmt eine injizierte agentVersion', () => {
    expect(asEvent(normalizeAiderEvent(EXIT, { agentVersion: '0.86.1' })).agent.version).toBe(
      '0.86.1',
    );
  });

  it('setzt session_id NICHT aus user_id (das ist eine Installations-Kennung, keine Session-ID)', () => {
    const event = asEvent(normalizeAiderEvent(CLI_SESSION));
    expect(event.session_id).toBeUndefined();
  });

  it('übernimmt eine vom Runner injizierte sessionId', () => {
    const event = asEvent(normalizeAiderEvent(CLI_SESSION, { sessionId: 'run-42' }));
    expect(event.session_id).toBe('run-42');
  });

  it('lässt model weg, wenn keins geliefert wird (statt es zu erfinden)', () => {
    const event = asEvent(normalizeAiderEvent(EXIT));
    expect(event.agent.model).toBeUndefined();
  });

  it('setzt NIE prompt oder message-Text (Analytics liefert keinen Inhalt)', () => {
    expect(asEvent(normalizeAiderEvent(MESSAGE_SEND)).prompt).toBeUndefined();
    expect(asEvent(normalizeAiderEvent(MESSAGE_SEND)).message).toBeUndefined();
    expect(asEvent(normalizeAiderEvent(CLI_SESSION)).tool).toBeUndefined();
  });
});

/**
 * E2E-Ingest-Smoke: belegt, dass die geteilte Ingest-Pipeline das inhaltslose
 * Aider-Event tatsächlich AKZEPTIERT. Aider liefert bei `message_send` KEINEN
 * Antworttext, der Normalizer lässt `message` daher leer. Hier wird die
 * so entstehende Event-Eingabe — GENAU in der Form, die `ingest-core.ts` vor dem
 * Append baut — durch die ECHTE Schema-Validierung der Pipeline geschickt
 * (`parseEventInput`/`auditEventInputSchema` aus @auditwall/audit-store). Kein Netz.
 */
describe('normalizeAiderEvent: Ingest-Smoke (Pipeline akzeptiert leeres assistant.message)', () => {
  /** Baut die Event-EINGABE analog ingest-core.ts (Inhaltsblöcke nur, wo vorhanden). */
  function toEventInput(
    ev: AiderNormalizedRawEvent,
    extra: Record<string, unknown> = {},
  ): Record<string, unknown> {
    return {
      schema_version: '0.1.0',
      event_id: `evt_${'0'.repeat(26)}`,
      event_type: ev.event_type,
      agent: { name: ev.agent.name, version: ev.agent.version, model: ev.agent.model ?? '' },
      session: { session_id: ev.session_id ?? 'run-1', cwd: ev.cwd ?? '/repo' },
      time: { observed_at: ev.observed_at ?? '2025-08-13T15:53:26.000Z' },
      risk: { score: 0, level: 'none', signals: [] },
      explanation: { summary: '', basis: [] },
      ...extra,
    };
  }

  it('ein message_send → assistant.message OHNE message-Block ist schema-gültig', () => {
    const event = asEvent(normalizeAiderEvent(MESSAGE_SEND, { sessionId: 'run-1' }));
    expect(event.event_type).toBe('assistant.message');
    // Ehrlich leer: kein message-Block, kein prompt-Block, kein tool-Block.
    expect('message' in event).toBe(false);
    expect('prompt' in event).toBe(false);
    expect(event.tool).toBeUndefined();

    // Die ECHTE Pipeline-Validierung akzeptiert das inhaltslose Event.
    const input = toEventInput(event);
    expect(() => parseEventInput(input)).not.toThrow();
    expect(parseEventInput(input).event_type).toBe('assistant.message');
    // Es gibt keinen (redigierten) Antworttext im gespeicherten Event.
    expect(parseEventInput(input).message).toBeUndefined();
  });

  it('auch cli session → session.start (ohne Inhalt) ist schema-gültig', () => {
    const event = asEvent(normalizeAiderEvent(CLI_SESSION, { sessionId: 'run-1' }));
    expect(() => parseEventInput(toEventInput(event))).not.toThrow();
  });

  it('die message-Kopplung ist echt: ein message-Block auf session.start wird abgewiesen', () => {
    // Negativ-Kontrolle — belegt, dass „message weglassen" die einzig gültige,
    // Darstellung für Aider ist (message ist NUR bei assistant.message erlaubt).
    const event = asEvent(normalizeAiderEvent(CLI_SESSION, { sessionId: 'run-1' }));
    const input = toEventInput(event, { message: { text_redacted: 'erfundene Antwort' } });
    expect(() => parseEventInput(input)).toThrow();
  });
});

describe('normalizeAiderEvent: Ignorieren statt Absturz', () => {
  it('ignoriert message_send_starting (inhaltslose Vor-Hälfte)', () => {
    const result = normalizeAiderEvent({ event: 'message_send_starting', properties: {} });
    expect(result.kind).toBe('ignored');
    if (result.kind === 'ignored') {
      expect(result.aiderEvent).toBe('message_send_starting');
      expect(result.reason).toMatch(/nicht abgebildet/);
    }
  });

  it('ignoriert command_*-Events (kein Command/Tool-Ergebnis in properties)', () => {
    expect(normalizeAiderEvent({ event: 'command_code', properties: {} }).kind).toBe('ignored');
    expect(normalizeAiderEvent({ event: 'command_run', properties: {} }).kind).toBe('ignored');
  });

  it('ignoriert auto_commits (Flag-Beacon ohne Lifecycle-Bedeutung)', () => {
    expect(normalizeAiderEvent({ event: 'auto_commits', properties: { enabled: true } }).kind).toBe(
      'ignored',
    );
  });

  it('ignoriert unbekannte/neue Event-Namen', () => {
    expect(normalizeAiderEvent({ event: 'brand_neu' }).kind).toBe('ignored');
  });

  it('ignoriert eine Zeile ohne event-Feld', () => {
    expect(normalizeAiderEvent({ properties: {} }).kind).toBe('ignored');
  });

  it('ignoriert eine nicht-Objekt-Payload, ohne zu werfen', () => {
    expect(normalizeAiderEvent('kein objekt').kind).toBe('ignored');
    expect(normalizeAiderEvent(null).kind).toBe('ignored');
    expect(normalizeAiderEvent(42).kind).toBe('ignored');
  });
});
