/**
 * Tests der reinen Live-Beobachtungs-Logik (ohne Electron, ohne echtes
 * fs.watch): Entprellung mit injizierten Timern, Session-Aggregation mehrerer
 * gleichzeitiger Sessions (laufend vs. finalisiert), fail-safe bei kaputter
 * Session sowie die Pfad-Leck-Prüfung der Push-Nutzlast (keine absoluten Pfade).
 */

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { SESSION_FILES } from '@auditwall/audit-store';

import {
  Debouncer,
  PFAD_REDIGIERT,
  buildSessionsSnapshot,
  findeAbsolutePfade,
  redigiereAbsolutePfade,
  type Zeitgeber,
} from './live-watch.js';
import { baueSession } from './testing.js';

/** Deterministischer Fake-Zeitgeber: hält anstehende Rückrufe bis zum Flush. */
class FakeZeitgeber implements Zeitgeber {
  private seq = 0;
  private readonly anstehend = new Map<number, () => void>();

  set(callback: () => void): unknown {
    this.seq += 1;
    const id = this.seq;
    this.anstehend.set(id, callback);
    return id;
  }

  clear(handle: unknown): void {
    this.anstehend.delete(handle as number);
  }

  /** Feuert alle anstehenden Rückrufe (simuliert das Verstreichen der Zeit). */
  flush(): void {
    const rueckrufe = [...this.anstehend.values()];
    this.anstehend.clear();
    for (const cb of rueckrufe) {
      cb();
    }
  }

  get offen(): number {
    return this.anstehend.size;
  }
}

describe('Debouncer (injizierte Timer)', () => {
  it('führt bei einem Sturm von Triggern die Aktion GENAU EINMAL aus', () => {
    const timer = new FakeZeitgeber();
    let aufrufe = 0;
    const d = new Debouncer(200, () => (aufrufe += 1), timer);

    d.trigger();
    d.trigger();
    d.trigger();
    expect(timer.offen).toBe(1); // jedes Trigger verwirft den vorherigen Timer
    expect(aufrufe).toBe(0); // noch nichts ausgeführt

    timer.flush();
    expect(aufrufe).toBe(1);
  });

  it('führt nach erneutem Trigger wieder aus', () => {
    const timer = new FakeZeitgeber();
    let aufrufe = 0;
    const d = new Debouncer(200, () => (aufrufe += 1), timer);

    d.trigger();
    timer.flush();
    d.trigger();
    timer.flush();
    expect(aufrufe).toBe(2);
  });

  it('cancel verwirft einen anstehenden Aufruf (kein Leak)', () => {
    const timer = new FakeZeitgeber();
    let aufrufe = 0;
    const d = new Debouncer(200, () => (aufrufe += 1), timer);

    d.trigger();
    expect(d.anstehend).toBe(true);
    d.cancel();
    expect(d.anstehend).toBe(false);
    timer.flush();
    expect(aufrufe).toBe(0);
  });

  it('feuert unter Dauerlast dank maxWait, ohne maxWait würde es aushungern', () => {
    // Virtuelle Zeit: Timer werden in der Reihenfolge ihres Fälligkeits-Zeitpunkts
    // ausgelöst, damit sich Debounce (200 ms) und maxWait (1000 ms) sauber trennen.
    class VirtuellerZeitgeber implements Zeitgeber {
      now = 0;
      private seq = 0;
      private readonly timers = new Map<number, { faelligBei: number; cb: () => void }>();
      set(cb: () => void, ms: number): unknown {
        this.seq += 1;
        this.timers.set(this.seq, { faelligBei: this.now + ms, cb });
        return this.seq;
      }
      clear(handle: unknown): void {
        this.timers.delete(handle as number);
      }
      advance(ms: number): void {
        this.now += ms;
        for (;;) {
          let faellig: [number, { faelligBei: number; cb: () => void }] | null = null;
          for (const eintrag of this.timers) {
            if (
              eintrag[1].faelligBei <= this.now &&
              (faellig === null || eintrag[1].faelligBei < faellig[1].faelligBei)
            ) {
              faellig = eintrag;
            }
          }
          if (faellig === null) {
            break;
          }
          this.timers.delete(faellig[0]);
          faellig[1].cb();
        }
      }
    }

    // MIT maxWait=1000: Dauer-Trigger im Abstand 100 ms (< 200 ms Debounce) — das
    // Ruhefenster kommt nie zur Ruhe, aber maxWait erzwingt eine Auslösung.
    const z1 = new VirtuellerZeitgeber();
    let mit = 0;
    const dMit = new Debouncer(200, () => (mit += 1), z1, 1000);
    for (let i = 0; i < 12; i += 1) {
      dMit.trigger();
      z1.advance(100);
    }
    expect(mit).toBeGreaterThanOrEqual(1);

    // OHNE maxWait: identischer Sturm → Aushungerung, nie ausgelöst.
    const z2 = new VirtuellerZeitgeber();
    let ohne = 0;
    const dOhne = new Debouncer(200, () => (ohne += 1), z2);
    for (let i = 0; i < 12; i += 1) {
      dOhne.trigger();
      z2.advance(100);
    }
    expect(ohne).toBe(0);
  });
});

describe('buildSessionsSnapshot (mehrere gleichzeitige Sessions)', () => {
  let root: string;

  beforeEach(() => {
    root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-live-'));
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('bildet laufende und finalisierte Sessions korrekt ab', () => {
    // Zwei gleichzeitig laufende Sessions (nicht finalisiert) + eine abgeschlossene.
    baueSession(root, { sessionId: 'laeuft-a', workspace: 'projekt-x', anzahl: 2 });
    baueSession(root, { sessionId: 'laeuft-b', workspace: 'projekt-y', anzahl: 3 });
    baueSession(root, {
      sessionId: 'fertig-c',
      workspace: 'projekt-x',
      anzahl: 2,
      finalisieren: true,
    });

    const snapshot = buildSessionsSnapshot(root, 7);
    expect(snapshot.revision).toBe(7);
    expect(snapshot.sessions).toHaveLength(3);

    const nach = (id: string) => snapshot.sessions.find((s) => s.sessionId === id);
    expect(nach('laeuft-a')?.finalized).toBe(false);
    expect(nach('laeuft-b')?.finalized).toBe(false);
    expect(nach('fertig-c')?.finalized).toBe(true);

    // Ereigniszahlen laufen mit (laufend = base ohne session.end).
    expect(nach('laeuft-b')?.eventCount).toBe(3);
    // finalisiert: base(2) + session.end
    expect(nach('fertig-c')?.eventCount).toBe(3);
  });

  it('reagiert live auf eine neu erschienene Session (höhere Zahl im nächsten Snapshot)', () => {
    baueSession(root, { sessionId: 's1', workspace: 'w', anzahl: 1 });
    const s1 = buildSessionsSnapshot(root, 1);
    expect(s1.sessions).toHaveLength(1);

    baueSession(root, { sessionId: 's2', workspace: 'w', anzahl: 1 });
    const s2 = buildSessionsSnapshot(root, 2);
    expect(s2.sessions).toHaveLength(2);
    expect(s2.revision).toBe(2);
  });

  it('ist fail-safe bei kaputtem Manifest (kein Absturz, manifestOk=false)', () => {
    const dir = baueSession(root, { sessionId: 'kaputt', workspace: 'w', anzahl: 1 });
    writeFileSync(path.join(dir, SESSION_FILES.manifest), 'DAS IST KEIN JSON {');
    baueSession(root, { sessionId: 'heil', workspace: 'w', anzahl: 1 });

    const snapshot = buildSessionsSnapshot(root, 1);
    expect(snapshot.sessions).toHaveLength(2);
    const kaputt = snapshot.sessions.find((s) => s.folderName.includes('kaputt'));
    // Ordnername enthält die Session-ID; Manifest unlesbar → manifestOk=false.
    expect(kaputt?.manifestOk).toBe(false);
  });

  it('liefert für einen nicht existierenden Root eine leere, gültige Nutzlast', () => {
    const snapshot = buildSessionsSnapshot(path.join(root, 'gibt-es-nicht'), 1);
    expect(snapshot.sessions).toEqual([]);
  });
});

describe('findeAbsolutePfade (Push-Leck-Prüfung)', () => {
  let root: string;

  beforeEach(() => {
    root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-leak-'));
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('Push-Nutzlast enthält KEINE absoluten Pfade und nicht den Audit-Root', () => {
    baueSession(root, { sessionId: 'a', workspace: 'projekt-x', anzahl: 2 });
    baueSession(root, { sessionId: 'b', workspace: 'projekt-y', anzahl: 1, finalisieren: true });

    const snapshot = buildSessionsSnapshot(root, 1);
    expect(findeAbsolutePfade(snapshot, root)).toEqual([]);
    // Zusätzliche Grobprüfung: der (private) Root-Pfad taucht nirgends im JSON auf.
    expect(JSON.stringify(snapshot)).not.toContain(root);
  });

  it('erkennt einen absoluten POSIX-Pfad (positive Kontrolle)', () => {
    const treffer = findeAbsolutePfade({ a: '/etc/passwd', b: 'harmlos' }, '/tmp/x');
    expect(treffer).toEqual(['/etc/passwd']);
  });

  it('erkennt einen eingebetteten Root-Pfad und einen Windows-Pfad', () => {
    expect(findeAbsolutePfade({ p: '/home/u/AuditWall/x' }, '/home/u/AuditWall')).toEqual([
      '/home/u/AuditWall/x',
    ]);
    expect(findeAbsolutePfade(['C:\\Users\\x'], '/root')).toEqual(['C:\\Users\\x']);
  });

  it('meldet nichts für rein relative Werte', () => {
    expect(
      findeAbsolutePfade({ folderName: '2026-07-05T14-32-10Z-claude-abc', ws: 'default' }, '/r'),
    ).toEqual([]);
  });
});

describe('redigiereAbsolutePfade (fail-closed REDAKTION statt Verwerfen)', () => {
  let root: string;

  beforeEach(() => {
    root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-redig-'));
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('redigiert nur pfad-verdächtige Freitextwerte und lässt die übrige Nutzlast intakt', () => {
    const eingang = {
      agentName: '/opt/agent', // pfad-artiger Freitext aus manipuliertem Manifest
      agentModel: 'claude-sonnet',
      sessionId: 'abc123',
      workspace: 'projekt-x',
      nested: ['harmlos', 'C:\\Users\\x'],
    };
    const raus = redigiereAbsolutePfade(eingang, '/root');
    expect(raus).toEqual({
      agentName: PFAD_REDIGIERT,
      agentModel: 'claude-sonnet',
      sessionId: 'abc123',
      workspace: 'projekt-x',
      nested: ['harmlos', PFAD_REDIGIERT],
    });
    expect(eingang.agentName).toBe('/opt/agent'); // Original bleibt unberührt (Deep-Clone)
  });

  it('redigiert eingebettete Audit-Wurzelpfade und lässt den Rest der Nutzlast erhalten', () => {
    const raus = redigiereAbsolutePfade(
      { a: '/home/u/AuditWall/leak', b: 'ok' },
      '/home/u/AuditWall',
    );
    expect(raus).toEqual({ a: PFAD_REDIGIERT, b: 'ok' });
  });

  it('legt bei EINER pfad-artigen Session den Live-Kanal für ALLE Sessions NICHT lahm', () => {
    // Kern-Regression: eine Session mit pfad-artigem agent.name darf den gesamten
    // Schnappschuss nicht mehr verwerfen — alle Sessions bleiben live sichtbar,
    // nur der verdächtige Wert wird geschwärzt und kein Root-Pfad leckt.
    baueSession(root, { sessionId: 'a', workspace: 'w', anzahl: 1 });
    const snapshot = buildSessionsSnapshot(root, 1);
    // Freitextfeld einer Session pfad-artig verfälschen (wie ein manipuliertes Manifest).
    snapshot.sessions[0]!.agentName = '/opt/agent';

    const bereinigt = redigiereAbsolutePfade(snapshot, root);
    expect(bereinigt.sessions).toHaveLength(1);
    expect(bereinigt.sessions[0]!.agentName).toBe(PFAD_REDIGIERT);
    expect(findeAbsolutePfade(bereinigt, root)).toEqual([]);
    expect(JSON.stringify(bereinigt)).not.toContain(root);
  });
});
