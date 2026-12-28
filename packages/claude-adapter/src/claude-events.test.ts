import { describe, expect, it } from 'vitest';

import {
  ClaudeEventParseError,
  KNOWN_CLAUDE_HOOK_EVENTS,
  parseClaudeHookPayload,
  safeParseClaudeHookPayload,
  schemaForClaudeEvent,
  genericClaudeEventSchema,
  preToolUseSchema,
} from './claude-events.js';

describe('parseClaudeHookPayload', () => {
  it('parst ein bekanntes Event und markiert es als known', () => {
    const parsed = parseClaudeHookPayload({
      hook_event_name: 'PreToolUse',
      session_id: 's1',
      tool_name: 'Bash',
      tool_input: { command: 'ls' },
    });
    expect(parsed.hookEventName).toBe('PreToolUse');
    expect(parsed.known).toBe(true);
    expect(parsed.data['tool_name']).toBe('Bash');
  });

  it('parst ein unbekanntes Event tolerant (known=false), ohne zu werfen', () => {
    const parsed = parseClaudeHookPayload({ hook_event_name: 'GanzNeuesEvent', foo: 1 });
    expect(parsed.hookEventName).toBe('GanzNeuesEvent');
    expect(parsed.known).toBe(false);
    expect(parsed.data['foo']).toBe(1);
  });

  it('behält unbekannte Zusatzfelder (verwirft nichts)', () => {
    const parsed = parseClaudeHookPayload({
      hook_event_name: 'SessionStart',
      model: 'claude-sonnet-5',
      extra_feld: { a: [1, 2] },
    });
    expect(parsed.data['extra_feld']).toEqual({ a: [1, 2] });
  });

  it('wirft bei Nicht-Objekt-Eingabe', () => {
    expect(() => parseClaudeHookPayload(42)).toThrow(ClaudeEventParseError);
    expect(() => parseClaudeHookPayload(null)).toThrow(ClaudeEventParseError);
    expect(() => parseClaudeHookPayload([1, 2])).toThrow(ClaudeEventParseError);
  });

  it('wirft bei fehlendem hook_event_name', () => {
    expect(() => parseClaudeHookPayload({ session_id: 'x' })).toThrow(ClaudeEventParseError);
    expect(() => parseClaudeHookPayload({ hook_event_name: '' })).toThrow(ClaudeEventParseError);
  });
});

describe('safeParseClaudeHookPayload', () => {
  it('liefert success:true für gültige Payloads', () => {
    const result = safeParseClaudeHookPayload({ hook_event_name: 'Stop' });
    expect(result.success).toBe(true);
  });

  it('liefert success:false statt zu werfen', () => {
    const result = safeParseClaudeHookPayload(undefined);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error).toMatch(/hook_event_name|JSON-Objekt/);
    }
  });
});

describe('schemaForClaudeEvent', () => {
  it('liefert das spezialisierte Schema für bekannte Events', () => {
    expect(schemaForClaudeEvent('PreToolUse')).toBe(preToolUseSchema);
  });

  it('liefert das generische Schema für unbekannte Events', () => {
    expect(schemaForClaudeEvent('Unbekannt')).toBe(genericClaudeEventSchema);
  });
});

describe('KNOWN_CLAUDE_HOOK_EVENTS', () => {
  it('enthält die zentralen Claude-Hook-Events', () => {
    for (const name of ['SessionStart', 'PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'Stop']) {
      expect(KNOWN_CLAUDE_HOOK_EVENTS).toContain(name);
    }
  });
});
