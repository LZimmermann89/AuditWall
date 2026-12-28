import { describe, expect, it } from 'vitest';

import {
  AiderEventParseError,
  parseAiderEvent,
  parseAiderJsonl,
  parseAiderJsonlLine,
  safeParseAiderEvent,
  safeParseAiderJsonlLine,
} from './events.js';

/**
 * ECHTE, verbatim übernommene Zeilen aus der offiziellen Aider-Beispieldatei
 * https://github.com/Aider-AI/aider/blob/main/aider/website/assets/sample-analytics.jsonl
 * (user_id gekürzt). Format belegt in aider/analytics.py `event()`.
 */
const REAL_CLI_SESSION =
  '{"event": "cli session", "properties": {"main_model": "gemini/gemini-2.5-pro", "weak_model": "gemini/gemini-2.5-flash-lite", "editor_model": "gemini/gemini-2.5-pro", "edit_format": "diff-fenced"}, "user_id": "c42c4e6b-f054-44d7-ae1f-6726cc41da88", "time": 1755100327}';
const REAL_MESSAGE_SEND_STARTING =
  '{"event": "message_send_starting", "properties": {}, "user_id": "c42c4e6b-f054-44d7-ae1f-6726cc41da88", "time": 1755100352}';
const REAL_MESSAGE_SEND =
  '{"event": "message_send", "properties": {"main_model": "gemini/gemini-2.5-pro", "edit_format": "ask", "prompt_tokens": 10006, "completion_tokens": 81, "total_tokens": 10087, "cost": 0.0133175, "total_cost": 0.0133175}, "user_id": "c42c4e6b-f054-44d7-ae1f-6726cc41da88", "time": 1755100406}';
const REAL_COMMAND_CODE =
  '{"event": "command_code", "properties": {}, "user_id": "c42c4e6b-f054-44d7-ae1f-6726cc41da88", "time": 1755105446}';
const REAL_AUTO_COMMITS =
  '{"event": "auto_commits", "properties": {"enabled": true}, "user_id": "c42c4e6b-f054-44d7-ae1f-6726cc41da88", "time": 1755099880}';
const REAL_EXIT =
  '{"event": "exit", "properties": {"reason": "Unknown edit format"}, "user_id": "c42c4e6b-f054-44d7-ae1f-6726cc41da88", "time": 1755099880}';

describe('parseAiderEvent (Objekt-Eingabe)', () => {
  it('parst ein echtes cli-session-Objekt und liefert properties/user_id/time', () => {
    const obj = JSON.parse(REAL_CLI_SESSION) as unknown;
    const parsed = parseAiderEvent(obj);
    expect(parsed.eventName).toBe('cli session');
    expect(parsed.properties['main_model']).toBe('gemini/gemini-2.5-pro');
    expect(parsed.properties['edit_format']).toBe('diff-fenced');
    expect(parsed.userId).toBe('c42c4e6b-f054-44d7-ae1f-6726cc41da88');
    expect(parsed.time).toBe(1755100327);
  });

  it('behandelt fehlende properties als leeres Objekt (nicht undefined)', () => {
    const parsed = parseAiderEvent({ event: 'exit' });
    expect(parsed.properties).toEqual({});
  });

  it('behält unbekannte Zusatzfelder (Versionsdrift-Toleranz)', () => {
    const parsed = parseAiderEvent({ event: 'cli session', brandneu: { tief: [1, 2, 3] } });
    expect(parsed.data['brandneu']).toEqual({ tief: [1, 2, 3] });
  });

  it('parst message_send inkl. Token-/Kosten-Metadaten', () => {
    const parsed = parseAiderEvent(JSON.parse(REAL_MESSAGE_SEND));
    expect(parsed.eventName).toBe('message_send');
    expect(parsed.properties['total_tokens']).toBe(10087);
    expect(parsed.properties['cost']).toBe(0.0133175);
  });

  it('wirft bei nicht-Objekt-Eingabe', () => {
    expect(() => parseAiderEvent('x')).toThrow(AiderEventParseError);
    expect(() => parseAiderEvent(null)).toThrow(AiderEventParseError);
    expect(() => parseAiderEvent(42)).toThrow(AiderEventParseError);
  });

  it('wirft ohne gültiges »event«-Feld', () => {
    expect(() => parseAiderEvent({ properties: {} })).toThrow(AiderEventParseError);
    expect(() => parseAiderEvent({ event: 123 })).toThrow(AiderEventParseError);
  });
});

describe('parseAiderJsonlLine (String-Eingabe)', () => {
  it('parst eine echte JSONL-Zeile', () => {
    const parsed = parseAiderJsonlLine(REAL_EXIT);
    expect(parsed?.eventName).toBe('exit');
    expect(parsed?.properties['reason']).toBe('Unknown edit format');
  });

  it('liefert undefined für Leer-/Whitespace-Zeilen (kein Fehler)', () => {
    expect(parseAiderJsonlLine('')).toBeUndefined();
    expect(parseAiderJsonlLine('   \t ')).toBeUndefined();
  });

  it('wirft bei kaputtem JSON (angerissene Tail-Zeile)', () => {
    expect(() => parseAiderJsonlLine('{"event": "exit"')).toThrow(AiderEventParseError);
  });
});

describe('safeParseAiderEvent / safeParseAiderJsonlLine (werfen nie)', () => {
  it('safeParseAiderEvent: success=true für gültiges Objekt', () => {
    const result = safeParseAiderEvent(JSON.parse(REAL_CLI_SESSION));
    expect(result.success).toBe(true);
  });

  it('safeParseAiderEvent: success=false statt zu werfen', () => {
    const result = safeParseAiderEvent(123);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error).toMatch(/kein JSON-Objekt/);
    }
  });

  it('safeParseAiderJsonlLine: kaputte Zeile → success=false', () => {
    const result = safeParseAiderJsonlLine('{kaputt');
    expect(result.success).toBe(false);
  });

  it('safeParseAiderJsonlLine: Leerzeile → success=true mit event undefined', () => {
    const result = safeParseAiderJsonlLine('  ');
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.event).toBeUndefined();
    }
  });
});

describe('parseAiderJsonl (mehrzeilig, robust)', () => {
  it('parst eine echte Analytics-Session Zeile für Zeile in Reihenfolge', () => {
    const text = [
      REAL_CLI_SESSION,
      REAL_MESSAGE_SEND_STARTING,
      REAL_MESSAGE_SEND,
      REAL_COMMAND_CODE,
      REAL_AUTO_COMMITS,
      REAL_EXIT,
      '', // abschließende Leerzeile (wie beim Append-Writer üblich)
    ].join('\n');
    const { events, skipped } = parseAiderJsonl(text);
    expect(skipped).toEqual([]);
    expect(events.map((e) => e.eventName)).toEqual([
      'cli session',
      'message_send_starting',
      'message_send',
      'command_code',
      'auto_commits',
      'exit',
    ]);
  });

  it('überspringt kaputte Zeilen (kein flush → angerissene Zeile) statt zu werfen', () => {
    const text = [REAL_CLI_SESSION, '{"event": "message_send"', REAL_EXIT].join('\n');
    const { events, skipped } = parseAiderJsonl(text);
    expect(events.map((e) => e.eventName)).toEqual(['cli session', 'exit']);
    expect(skipped).toHaveLength(1);
    expect(skipped[0]?.line).toBe(2);
  });
});
