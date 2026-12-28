/**
 * Tests des reinen Intervall-Pollers mit injiziertem Zeitgeber (headless,
 * deterministisch) — Teil von `npm run verify`.
 */

import { describe, expect, it } from 'vitest';

import { RunningSessionsPoller } from './agent-poller.js';
import type { Zeitgeber } from './live-watch.js';

/** Zeitgeber-Attrappe: sammelt geplante Callbacks; `feuere` löst den letzten aus. */
class FakeZeitgeber implements Zeitgeber {
  private nextId = 1;
  private geplant = new Map<number, () => void>();

  set(callback: () => void, ms: number): unknown {
    void ms; // Intervall im Test irrelevant — wir feuern manuell
    const id = this.nextId++;
    this.geplant.set(id, callback);
    return id;
  }
  clear(handle: unknown): void {
    this.geplant.delete(handle as number);
  }
  /** Feuert den aktuell einzigen geplanten Timer (der Poller plant stets genau einen). */
  feuere(): void {
    const eintrag = [...this.geplant.entries()][0];
    if (eintrag === undefined) {
      throw new Error('Kein geplanter Timer.');
    }
    this.geplant.delete(eintrag[0]);
    eintrag[1]();
  }
  get anzahlGeplant(): number {
    return this.geplant.size;
  }
}

describe('RunningSessionsPoller', () => {
  it('start liefert sofort einen Tick und plant den nächsten', () => {
    const z = new FakeZeitgeber();
    let ticks = 0;
    const p = new RunningSessionsPoller(1000, () => (ticks += 1), z);

    p.start();
    expect(ticks).toBe(1); // sofortiger Erst-Tick
    expect(z.anzahlGeplant).toBe(1); // Folge-Tick geplant

    z.feuere();
    expect(ticks).toBe(2);
    expect(z.anzahlGeplant).toBe(1); // wieder ein Folge-Tick geplant
  });

  it('start ist idempotent (kein doppelter Poller)', () => {
    const z = new FakeZeitgeber();
    let ticks = 0;
    const p = new RunningSessionsPoller(1000, () => (ticks += 1), z);
    p.start();
    p.start();
    expect(ticks).toBe(1);
    expect(z.anzahlGeplant).toBe(1);
  });

  it('stop bricht sauber ab; ein danach gefeuerter Timer tickt nicht mehr', () => {
    const z = new FakeZeitgeber();
    let ticks = 0;
    const p = new RunningSessionsPoller(1000, () => (ticks += 1), z);
    p.start();
    expect(ticks).toBe(1);
    p.stop();
    expect(z.anzahlGeplant).toBe(0);
    expect(p.anstehend).toBe(false);
    p.stop(); // idempotent
    expect(ticks).toBe(1);
  });

  it('ein Tick-Fehler reißt den Poller nicht ab', () => {
    const z = new FakeZeitgeber();
    let ticks = 0;
    const p = new RunningSessionsPoller(
      1000,
      () => {
        ticks += 1;
        throw new Error('Tick kaputt');
      },
      z,
    );
    p.start();
    expect(ticks).toBe(1);
    expect(z.anzahlGeplant).toBe(1); // trotz Fehler weiter geplant
    z.feuere();
    expect(ticks).toBe(2);
  });
});
