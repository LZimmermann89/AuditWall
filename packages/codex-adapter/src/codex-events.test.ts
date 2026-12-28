import { describe, expect, it } from 'vitest';

import {
  CODEX_HOOK_EVENT_SCHEMAS,
  CodexEventParseError,
  KNOWN_CODEX_HOOK_EVENTS,
  parseCodexHookPayload,
  resolveCodexEventName,
  safeParseCodexHookPayload,
  schemaForCodexEvent,
} from './codex-events.js';

describe('resolveCodexEventName', () => {
  it('bevorzugt hook_event_name', () => {
    expect(resolveCodexEventName({ hook_event_name: 'PreToolUse', event: 'X' })).toBe('PreToolUse');
  });

  it('fällt auf event/event_name zurück', () => {
    expect(resolveCodexEventName({ event: 'SessionStart' })).toBe('SessionStart');
    expect(resolveCodexEventName({ event_name: 'SessionEnd' })).toBe('SessionEnd');
  });

  it('liefert undefined ohne erkennbaren Namen', () => {
    expect(resolveCodexEventName({})).toBeUndefined();
    expect(resolveCodexEventName({ hook_event_name: '   ' })).toBeUndefined();
  });
});

describe('KNOWN_CODEX_HOOK_EVENTS', () => {
  it('enthält genau die spezialisiert modellierten Events', () => {
    expect([...KNOWN_CODEX_HOOK_EVENTS].sort()).toEqual([
      'PermissionRequest',
      'PostToolUse',
      'PreToolUse',
      'SessionEnd',
      'SessionStart',
      'Stop',
      'SubagentStop',
      'UserPromptSubmit',
    ]);
  });
});

describe('schemaForCodexEvent', () => {
  it('liefert das spezialisierte Schema für bekannte Events', () => {
    expect(schemaForCodexEvent('PreToolUse')).toBe(CODEX_HOOK_EVENT_SCHEMAS.PreToolUse);
  });

  it('liefert das generische Schema für unbekannte Events', () => {
    expect(schemaForCodexEvent('Notification')).not.toBe(CODEX_HOOK_EVENT_SCHEMAS.PreToolUse);
  });
});

describe('parseCodexHookPayload', () => {
  it('parst ein bekanntes Event und markiert known=true', () => {
    const parsed = parseCodexHookPayload({ hook_event_name: 'PreToolUse', tool_name: 'shell' });
    expect(parsed.hookEventName).toBe('PreToolUse');
    expect(parsed.known).toBe(true);
    expect(parsed.data['tool_name']).toBe('shell');
  });

  it('behält unbekannte Zusatzfelder (Versionsdrift-Toleranz)', () => {
    const parsed = parseCodexHookPayload({
      hook_event_name: 'SessionStart',
      brandneu: { tief: [1, 2, 3] },
    });
    expect(parsed.data['brandneu']).toEqual({ tief: [1, 2, 3] });
  });

  it('markiert unbekannte Event-Namen als known=false, ohne zu werfen', () => {
    const parsed = parseCodexHookPayload({ hook_event_name: 'Notification' });
    expect(parsed.known).toBe(false);
    expect(parsed.hookEventName).toBe('Notification');
  });

  it('wirft bei nicht-objekt-Payload', () => {
    expect(() => parseCodexHookPayload('x')).toThrow(CodexEventParseError);
    expect(() => parseCodexHookPayload(null)).toThrow(CodexEventParseError);
  });

  it('wirft ohne erkennbaren Event-Namen', () => {
    expect(() => parseCodexHookPayload({ foo: 'bar' })).toThrow(CodexEventParseError);
  });
});

describe('safeParseCodexHookPayload', () => {
  it('liefert success:true für gültige Payload', () => {
    const result = safeParseCodexHookPayload({ event: 'SessionEnd' });
    expect(result.success).toBe(true);
  });

  it('liefert success:false statt zu werfen', () => {
    const result = safeParseCodexHookPayload(123);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error).toMatch(/kein JSON-Objekt/);
    }
  });
});
