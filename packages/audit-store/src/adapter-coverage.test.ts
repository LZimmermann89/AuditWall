import { describe, expect, it } from 'vitest';

import {
  adapterCoverage,
  AIDER_AGENT_NAME,
  canEnforcePolicy,
  CLAUDE_AGENT_NAME,
  CODEX_AGENT_NAME,
  GEMINI_AGENT_NAME,
} from './adapter-coverage.js';

const AGENTEN = [CLAUDE_AGENT_NAME, CODEX_AGENT_NAME, GEMINI_AGENT_NAME, AIDER_AGENT_NAME];

describe('adapterCoverage', () => {
  it.each(AGENTEN)('%s: nennt, was erfasst wird und was fehlt', (agent) => {
    const abdeckung = adapterCoverage(agent);
    expect(abdeckung.agent).toBe(agent);
    expect(abdeckung.label).not.toBe(agent);
    expect(abdeckung.erfasst.length).toBeGreaterThan(0);
    expect(abdeckung.nichtErfasst.length).toBeGreaterThan(0);
  });

  it('behauptet zu einem unbekannten Agenten nichts', () => {
    expect(adapterCoverage('neu').erfasst).toEqual([]);
    expect(canEnforcePolicy('neu')).toBe(false);
  });

  it('nur wer Hooks hat, kann sperren, und die Texte sagen dasselbe', () => {
    expect(AGENTEN.filter(canEnforcePolicy)).toEqual(AGENTEN.slice(0, 3));
    expect(adapterCoverage(AIDER_AGENT_NAME).kurz).toContain('keine Sperren');
    for (const agent of [CODEX_AGENT_NAME, GEMINI_AGENT_NAME]) {
      expect(adapterCoverage(agent).kurz).toMatch(/Sperren.* wirken/);
    }
  });
});
