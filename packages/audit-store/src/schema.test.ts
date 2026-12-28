import { describe, expect, it } from 'vitest';

import {
  EVENT_ID_REGEX,
  EVENT_TYPES,
  SCHEMA_VERSION,
  auditEventInputSchema,
  auditEventSchema,
  parseEvent,
  parseEventInput,
  schemaVersionSchema,
  validateEvent,
} from './schema.js';
import { makeEvent, makeEventInput } from './testing/fixtures.js';
import { newEventId } from './ulid.js';

describe('schema 0.1.0', () => {
  it('exportiert die aktuelle Schema-Version', () => {
    expect(SCHEMA_VERSION).toBe('0.1.0');
    expect(schemaVersionSchema.safeParse('0.1.0').success).toBe(true);
    expect(schemaVersionSchema.safeParse('9.9.9').success).toBe(false);
  });

  it('akzeptiert ein vollständiges gültiges Event', () => {
    const event = makeEvent();
    const ergebnis = validateEvent(event);
    expect(ergebnis.valid).toBe(true);
    expect(ergebnis.errors).toEqual([]);
    expect(parseEvent(event)).toEqual(event);
  });

  it('akzeptiert alle 18 Event-Typen', () => {
    expect(EVENT_TYPES).toHaveLength(18);
    for (const eventType of EVENT_TYPES) {
      const event = makeEvent({ event_type: eventType });
      expect(validateEvent(event).valid, `event_type ${eventType}`).toBe(true);
    }
  });

  it('koppelt den policy-Block an policy.decision und lässt nur bekannte Aktionen zu', () => {
    const policy = { action: 'block', enforced: true, event_ref: newEventId() } as const;
    expect(validateEvent(makeEvent({ event_type: 'policy.decision', policy })).valid).toBe(true);
    expect(validateEvent(makeEvent({ event_type: 'policy.decision' })).valid).toBe(true);
    expect(validateEvent(makeEvent({ event_type: 'tool.pre', policy })).valid).toBe(false);
    expect(
      validateEvent({
        ...makeEvent({ event_type: 'policy.decision' }),
        policy: { ...policy, action: 'sprengen' },
      }).valid,
    ).toBe(false);
  });

  it('nimmt eine Aufrufkennung am Werkzeug an, aber keine leere', () => {
    const tool = { name: 'Bash', input_redacted: {}, response_redacted: {} };
    expect(validateEvent(makeEvent({ tool: { ...tool, use_id: 'toolu_1' } })).valid).toBe(true);
    expect(validateEvent(makeEvent({ tool: { ...tool, use_id: '' } })).valid).toBe(false);
  });

  it('koppelt den reasoning-Block additiv an assistant.reasoning', () => {
    // Vom Agenten AUSGEGEBENES Reasoning (Modell-Ausgabe, redigiert) ist nur beim
    // eigens dafür vorgesehenen Event-Typ erlaubt.
    const reasoning = makeEvent({
      event_type: 'assistant.reasoning',
      reasoning: { text_redacted: 'Ich prüfe zuerst die Tests, dann den Build.' },
    });
    expect(validateEvent(reasoning).valid).toBe(true);

    // reasoning bei fremdem Event-Typ → abgelehnt (verhindert Fehletikettierung).
    const falsch = makeEvent({
      event_type: 'assistant.message',
      reasoning: { text_redacted: 'x' },
    });
    const ergebnis = validateEvent(falsch);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.errors.join(' ')).toContain('assistant.reasoning');

    // assistant.reasoning OHNE Block bleibt gültig (KEIN PHANTOM: leerer Fall).
    expect(validateEvent(makeEvent({ event_type: 'assistant.reasoning' })).valid).toBe(true);
  });

  it('akzeptiert optionale Blöcke (tool, git, prompt, message) korrekt gekoppelt', () => {
    const mitGit = makeEvent({
      git: {
        repo_root: '/tmp/projekt',
        branch: 'main',
        head_before: 'abc',
        head_after: 'def',
        diff_ref: 'evidence/diffs/evt_x.diff',
      },
    });
    expect(validateEvent(mitGit).valid).toBe(true);

    const prompt = makeEvent({
      event_type: 'prompt.user',
      prompt: { text_redacted: 'Bitte Tests fixen' },
    });
    expect(validateEvent(prompt).valid).toBe(true);

    const message = makeEvent({
      event_type: 'assistant.message',
      message: { text_redacted: 'Ich führe die Tests aus.' },
    });
    expect(validateEvent(message).valid).toBe(true);
  });

  it('lehnt prompt/message bei fremden Event-Typen ab', () => {
    const falscherPrompt = makeEvent({ event_type: 'tool.post', prompt: { text_redacted: 'x' } });
    const ergebnis = validateEvent(falscherPrompt);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.errors.join(' ')).toContain('prompt.user');

    const falscheMessage = makeEvent({
      event_type: 'session.start',
      message: { text_redacted: 'x' },
    });
    expect(validateEvent(falscheMessage).valid).toBe(false);

    const start = { source: 'resume' as const };
    expect(validateEvent(makeEvent({ event_type: 'session.start', start })).valid).toBe(true);
    expect(validateEvent(makeEvent({ event_type: 'session.end', start })).valid).toBe(false);
  });

  it('lehnt ungültige Felder ab (Negativfälle)', () => {
    const faelle: Array<[string, unknown]> = [
      ['falsche schema_version', makeEvent({ schema_version: '0.2.0' as never })],
      ['ungültige event_id', makeEvent({ event_id: 'evt_klein' })],
      ['unbekannter event_type', makeEvent({ event_type: 'tool.unknown' as never })],
      ['leerer agent.name', makeEvent({ agent: { name: '', version: 'v', model: 'm' } })],
      ['Zeitstempel nicht UTC', makeEvent({ time: { observed_at: '2026-07-05T14:32:10+02:00' } })],
      [
        'negative duration_ms',
        makeEvent({ time: { observed_at: '2026-07-05T12:00:00Z', duration_ms: -1 } }),
      ],
      [
        'ungültiges Hash-Format',
        makeEvent({
          integrity: { prev_event_hash: 'sha256:xyz', event_hash: `sha256:${'a'.repeat(64)}` },
        }),
      ],
      [
        'unbekannte Risikostufe',
        makeEvent({ risk: { score: 1, level: 'extrem' as never, signals: [] } }),
      ],
      ['kein Objekt', 'kein-event'],
      ['null', null],
    ];
    for (const [name, wert] of faelle) {
      expect(validateEvent(wert).valid, name).toBe(false);
    }
  });

  it('parseEvent wirft eine deutsche Fehlermeldung mit Feldpfad', () => {
    const kaputt = makeEvent({ event_id: 'nix' });
    expect(() => parseEvent(kaputt)).toThrowError(/Ungültiges Audit-Event: .*event_id/);
  });

  it('validiert Event-Eingaben ohne integrity separat', () => {
    const input = makeEventInput();
    expect(auditEventInputSchema.safeParse(input).success).toBe(true);
    expect(parseEventInput(input)).toEqual(input);
    // Eingabe MIT integrity ist für das Voll-Schema gültig, für die Eingabe egal:
    expect(auditEventSchema.safeParse(input).success).toBe(false);
    expect(() => parseEventInput({ ...input, event_id: 'nix' })).toThrowError(
      /Ungültige Event-Eingabe/,
    );
  });

  it('EVENT_ID_REGEX passt zum Format evt_<ULID>', () => {
    expect(EVENT_ID_REGEX.test(`evt_${'0'.repeat(26)}`)).toBe(true);
    expect(EVENT_ID_REGEX.test('evt_zuKurz')).toBe(false);
    expect(EVENT_ID_REGEX.test(`EVT_${'0'.repeat(26)}`)).toBe(false);
  });
});
