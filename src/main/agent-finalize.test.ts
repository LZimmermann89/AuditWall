/**
 * Tests des reinen Finalisierungs-Detektors (headless) — Teil von `npm run verify`.
 */

import { describe, expect, it } from 'vitest';

import { FinalizeTracker } from './agent-finalize.js';

describe('FinalizeTracker', () => {
  it('erster Tick etabliert nur die Baseline (kein Auto-Öffnen historischer Sessions)', () => {
    const t = new FinalizeTracker();
    expect(
      t.update([
        { ref: 'a', finalized: true },
        { ref: 'b', finalized: false },
      ]),
    ).toEqual([]);
  });

  it('meldet eine SEIT dem letzten Tick NEU finalisierte Session', () => {
    const t = new FinalizeTracker();
    t.update([{ ref: 'a', finalized: false }]); // Baseline
    expect(t.update([{ ref: 'a', finalized: true }])).toEqual(['a']);
    // Bereits gemeldet → beim nächsten Tick nicht erneut.
    expect(t.update([{ ref: 'a', finalized: true }])).toEqual([]);
  });

  it('meldet mehrere neue Finalisierungen, aber keine bereits bekannten', () => {
    const t = new FinalizeTracker();
    t.update([
      { ref: 'a', finalized: true },
      { ref: 'b', finalized: false },
    ]); // Baseline: a bekannt
    const neu = t.update([
      { ref: 'a', finalized: true },
      { ref: 'b', finalized: true },
      { ref: 'c', finalized: true },
    ]);
    expect(neu.sort()).toEqual(['b', 'c']);
  });
});
