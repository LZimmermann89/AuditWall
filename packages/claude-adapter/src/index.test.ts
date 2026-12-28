import { describe, expect, it } from 'vitest';

import {
  ADAPTER_AGENT,
  CLAUDE_AGENT_NAME,
  CLAUDE_EVENT_TO_TYPE,
  buildHookDecision,
  computeHookConfigHash,
  installClaudeHooks,
  normalizeClaudeEvent,
  parseClaudeHookPayload,
} from './index.js';

describe('@auditwall/claude-adapter: öffentliche API', () => {
  it('exportiert die Agent-Kennung für Claude Code', () => {
    expect(ADAPTER_AGENT).toBe('claude-code');
    expect(CLAUDE_AGENT_NAME).toBe('claude-code');
  });

  it('exportiert die zentralen Funktionen der fünf Module', () => {
    expect(typeof parseClaudeHookPayload).toBe('function');
    expect(typeof normalizeClaudeEvent).toBe('function');
    expect(typeof buildHookDecision).toBe('function');
    expect(typeof installClaudeHooks).toBe('function');
    expect(typeof computeHookConfigHash).toBe('function');
  });

  it('exportiert die Mapping-Tabelle', () => {
    expect(CLAUDE_EVENT_TO_TYPE.SessionStart).toBe('session.start');
  });
});
