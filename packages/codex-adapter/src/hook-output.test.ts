import { describe, expect, it } from 'vitest';

import { serializeCodexDecision } from './hook-output.js';

describe('serializeCodexDecision', () => {
  it('Ablehnung in der Form, die Codex umsetzt', () => {
    expect(JSON.parse(serializeCodexDecision('deny', 'Grund'))).toEqual({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: 'Grund',
      },
    });
  });

  it('eine Ablehnung hat immer eine Begründung, sonst verwirft Codex sie', () => {
    expect(serializeCodexDecision('deny', '  ')).toContain('Von AuditWall gesperrt.');
  });

  it('eine Warnung enthält keine Entscheidung', () => {
    expect(JSON.parse(serializeCodexDecision('warn', 'Achtung'))).toEqual({
      systemMessage: 'Achtung',
    });
  });
});
