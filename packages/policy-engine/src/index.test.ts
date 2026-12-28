import { describe, expect, it } from 'vitest';

import {
  POLICY_ACTIONS,
  DECISION_ACTIONS,
  STANDARD_RULES,
  classifyCommand,
  evaluate,
  resolveInsideWorkspace,
  resolvePolicy,
} from './index.js';

describe('@auditwall/policy-engine: öffentliche API', () => {
  it('exportiert die drei Regel-Aktionen (abwärtskompatibel)', () => {
    expect(POLICY_ACTIONS).toEqual(['block', 'ask', 'flag']);
  });

  it('exportiert die vier Entscheidungs-Aktionen', () => {
    expect(DECISION_ACTIONS).toEqual(['allow', 'block', 'ask', 'flag']);
  });

  it('exportiert die Kernfunktionen und Standardregeln', () => {
    expect(typeof evaluate).toBe('function');
    expect(typeof classifyCommand).toBe('function');
    expect(typeof resolveInsideWorkspace).toBe('function');
    expect(typeof resolvePolicy).toBe('function');
    expect(STANDARD_RULES.length).toBeGreaterThanOrEqual(20);
  });

  it('jede Standardregel hat eindeutige ID, deutsche Beschreibung und Signal', () => {
    const ids = STANDARD_RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const r of STANDARD_RULES) {
      expect(r.beschreibung.length).toBeGreaterThan(10);
      expect(r.risk_signal.length).toBeGreaterThan(0);
    }
  });
});
