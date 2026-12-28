import { describe, expect, it } from 'vitest';

import { serializeGeminiDecision } from './hook-output.js';

describe('serializeGeminiDecision', () => {
  it('Ablehnung mit Begründung', () => {
    expect(JSON.parse(serializeGeminiDecision('deny', 'Grund'))).toEqual({
      decision: 'deny',
      reason: 'Grund',
    });
    expect(serializeGeminiDecision('deny', '')).toContain('Von AuditWall gesperrt.');
  });

  it('Rückfrage zeigt den Grund im Dialog', () => {
    expect(JSON.parse(serializeGeminiDecision('ask', 'Grund'))).toEqual({
      decision: 'ask',
      reason: 'Grund',
      systemMessage: 'Grund',
    });
  });
});
