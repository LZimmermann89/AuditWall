/**
 * Tests der reinen Agent-Überwachungs-Logik (ohne DOM, ohne Electron):
 * Auto-Popup-Auslösung, Projektlisten-Darstellung/Status, Auto-Öffnen-Entscheidung
 * und die Textbausteine (korrekt-offen, nicht „erst nach Neustart").
 */

import { describe, expect, it } from 'vitest';

import type { AppSettings, RecordableProject, RunningAgentSession } from '../shared/types.js';
import {
  AUFZEICHNUNG_TEXTE,
  beiSnapshot,
  ermittlePopupKandidat,
  initialerPopupZustand,
  laufendeAriaLabel,
  laufendeStatusText,
  laufendeZusammenfassung,
  popupFrage,
  popupNieMehr,
  popupSchliessen,
  projektSchalterAria,
  projektStatusText,
  LogOeffnungsSammler,
  type SammelZeitgeber,
  sollLogOrdnerOeffnen,
  sortiereProjekte,
  zaehleAufgezeichnet,
  type PopupZustand,
} from './agentprojekte.js';

function laufend(overrides: Partial<RunningAgentSession> = {}): RunningAgentSession {
  return {
    pid: 1234,
    projectPath: '/home/nutzer/projektA',
    projectName: 'projektA',
    recording: false,
    ...overrides,
  };
}

function projekt(overrides: Partial<RecordableProject> = {}): RecordableProject {
  return {
    projectPath: '/home/nutzer/projektA',
    projectName: 'projektA',
    recording: false,
    broken: false,
    running: false,
    ...overrides,
  };
}

describe('ermittlePopupKandidat', () => {
  it('neue Session in Aus-Projekt → Kandidat', () => {
    const k = ermittlePopupKandidat([laufend({ recording: false })], new Set(), new Set());
    expect(k).toEqual({ projectPath: '/home/nutzer/projektA', projectName: 'projektA' });
  });

  it('bereits aufgezeichnet → kein Kandidat', () => {
    expect(ermittlePopupKandidat([laufend({ recording: true })], new Set(), new Set())).toBeNull();
  });

  it('dauerhaft ignoriert („nie") → kein Kandidat', () => {
    const ignoriert = new Set(['/home/nutzer/projektA']);
    expect(ermittlePopupKandidat([laufend()], new Set(), ignoriert)).toBeNull();
  });

  it('bereits behandelt → kein erneuter Kandidat', () => {
    const behandelt = new Set(['/home/nutzer/projektA']);
    expect(ermittlePopupKandidat([laufend()], behandelt, new Set())).toBeNull();
  });

  it('überspringt aufgezeichnete und wählt das erste offene Aus-Projekt', () => {
    const k = ermittlePopupKandidat(
      [
        laufend({ projectPath: '/p/an', projectName: 'an', recording: true }),
        laufend({ projectPath: '/p/aus', projectName: 'aus', recording: false }),
      ],
      new Set(),
      new Set(),
    );
    expect(k?.projectName).toBe('aus');
  });
});

describe('Popup-Zustandsmaschine (beiSnapshot / schliessen / nieMehr)', () => {
  it('öffnet ein Popup für ein neues Aus-Projekt und merkt es als behandelt', () => {
    const z0 = initialerPopupZustand();
    const z1 = beiSnapshot(z0, [laufend()]);
    expect(z1.offen?.projectName).toBe('projektA');
    expect(z1.behandelt.has('/home/nutzer/projektA')).toBe(true);
  });

  it('öffnet KEIN Popup für ein bereits aufgezeichnetes Projekt', () => {
    const z = beiSnapshot(initialerPopupZustand(), [laufend({ recording: true })]);
    expect(z.offen).toBeNull();
  });

  it('öffnet KEIN zweites Popup, solange eines offen ist', () => {
    const z1 = beiSnapshot(initialerPopupZustand(), [
      laufend({ projectPath: '/p/a', projectName: 'a' }),
    ]);
    const z2 = beiSnapshot(z1, [
      laufend({ projectPath: '/p/a', projectName: 'a' }),
      laufend({ projectPath: '/p/b', projectName: 'b' }),
    ]);
    expect(z2.offen?.projectName).toBe('a'); // unverändert
  });

  it('nach „Nicht jetzt" erscheint dasselbe Projekt nicht erneut, aber ein anderes schon', () => {
    let z: PopupZustand = beiSnapshot(initialerPopupZustand(), [
      laufend({ projectPath: '/p/a', projectName: 'a' }),
    ]);
    z = popupSchliessen(z);
    expect(z.offen).toBeNull();
    // Gleiches Projekt erneut im Snapshot → kein erneutes Popup (behandelt).
    z = beiSnapshot(z, [laufend({ projectPath: '/p/a', projectName: 'a' })]);
    expect(z.offen).toBeNull();
    // Ein anderes Aus-Projekt → neues Popup.
    z = beiSnapshot(z, [laufend({ projectPath: '/p/b', projectName: 'b' })]);
    expect(z.offen?.projectName).toBe('b');
  });

  it('„Nie für dieses Projekt" merkt es dauerhaft und unterdrückt künftige Popups', () => {
    let z: PopupZustand = beiSnapshot(initialerPopupZustand(), [
      laufend({ projectPath: '/p/a', projectName: 'a' }),
    ]);
    z = popupNieMehr(z, '/p/a');
    expect(z.offen).toBeNull();
    expect(z.ignoriert.has('/p/a')).toBe(true);
    // Selbst nach „behandelt"-Reset bliebe es ignoriert:
    const frisch: PopupZustand = { offen: null, behandelt: new Set(), ignoriert: z.ignoriert };
    expect(
      beiSnapshot(frisch, [laufend({ projectPath: '/p/a', projectName: 'a' })]).offen,
    ).toBeNull();
  });

  it('nimmt vorab bekannte „nie"-Projekte aus initialerPopupZustand an', () => {
    const z = initialerPopupZustand(new Set(['/p/x']));
    expect(beiSnapshot(z, [laufend({ projectPath: '/p/x', projectName: 'x' })]).offen).toBeNull();
  });
});

describe('sollLogOrdnerOeffnen (Auto-Öffnen abhängig von der Einstellung)', () => {
  const an: AppSettings = { autoOpenLogFolderOnFinalize: true };
  const aus: AppSettings = { autoOpenLogFolderOnFinalize: false };

  it('öffnet, wenn die Einstellung an ist', () => {
    expect(sollLogOrdnerOeffnen(an)).toBe(true);
  });

  it('öffnet nicht, wenn die Einstellung aus ist', () => {
    expect(sollLogOrdnerOeffnen(aus)).toBe(false);
  });

  it('öffnet nicht bei unbekanntem Status (null, fail-safe)', () => {
    expect(sollLogOrdnerOeffnen(null)).toBe(false);
  });
});

describe('Projektlisten-Darstellung/Status', () => {
  it('projektStatusText benennt Aufzeichnungs- UND Laufzustand als Worte (nicht nur Farbe)', () => {
    expect(projektStatusText(projekt({ recording: true, running: true }))).toBe(
      'wird aufgezeichnet · Session läuft gerade',
    );
    expect(projektStatusText(projekt({ broken: true }))).toContain('Aufzeichnung unterbrochen');
    expect(projektStatusText(projekt({ recording: false, running: false }))).toBe(
      'nicht aufgezeichnet · keine laufende Session',
    );
  });

  it('projektSchalterAria unterscheidet ein-/ausschalten', () => {
    expect(projektSchalterAria(projekt({ recording: false, projectName: 'p' }))).toContain(
      'einschalten',
    );
    expect(projektSchalterAria(projekt({ recording: true, projectName: 'p' }))).toContain(
      'ausschalten',
    );
  });

  it('sortiereProjekte: laufende zuerst, dann aufzeichnende, dann alphabetisch', () => {
    const liste = [
      projekt({ projectPath: '/p/z', projectName: 'z', running: false, recording: false }),
      projekt({ projectPath: '/p/a', projectName: 'a', running: false, recording: true }),
      projekt({ projectPath: '/p/b', projectName: 'b', running: true, recording: false }),
    ];
    expect(sortiereProjekte(liste).map((p) => p.projectName)).toEqual(['b', 'a', 'z']);
  });

  it('sortiereProjekte ist deterministisch bei Gleichstand (Name, dann Pfad)', () => {
    const liste = [
      projekt({ projectPath: '/p/2', projectName: 'gleich', running: true, recording: false }),
      projekt({ projectPath: '/p/1', projectName: 'gleich', running: true, recording: false }),
    ];
    expect(sortiereProjekte(liste).map((p) => p.projectPath)).toEqual(['/p/1', '/p/2']);
  });

  it('zaehleAufgezeichnet zählt aktive Aufzeichnungen', () => {
    expect(zaehleAufgezeichnet([projekt({ recording: true }), projekt({ recording: false })])).toBe(
      1,
    );
  });
});

describe('Live-Monitor-Darstellung', () => {
  it('laufendeStatusText/AriaLabel sind ehrlich', () => {
    expect(laufendeStatusText(laufend({ recording: true }))).toBe('wird aufgezeichnet');
    expect(laufendeStatusText(laufend({ recording: false }))).toBe('nicht aufgezeichnet');
    expect(laufendeAriaLabel(laufend({ projectName: 'p', recording: false }))).toContain(
      'nicht aufgezeichnet',
    );
  });

  it('laufendeZusammenfassung fasst knapp zusammen (aria-live)', () => {
    expect(laufendeZusammenfassung([])).toContain('keine');
    expect(laufendeZusammenfassung([laufend({ recording: true })])).toContain(
      'alle werden aufgezeichnet',
    );
    const gemischt = laufendeZusammenfassung([
      laufend({ projectPath: '/a', recording: true }),
      laufend({ projectPath: '/b', recording: false }),
    ]);
    expect(gemischt).toContain('2 laufende Sessions');
    expect(gemischt).toContain('1 davon wird nicht aufgezeichnet');
  });
});

describe('LogOeffnungsSammler (Burst-Zusammenfassung: höchstens EIN Fenster)', () => {
  /** Zeitgeber-Attrappe: hält genau EINEN geplanten Callback (trailing debounce). */
  class FakeZeitgeber implements SammelZeitgeber {
    private nextId = 1;
    private geplant = new Map<number, () => void>();
    set(callback: () => void, ms: number): unknown {
      void ms;
      const id = this.nextId++;
      this.geplant.set(id, callback);
      return id;
    }
    clear(handle: unknown): void {
      this.geplant.delete(handle as number);
    }
    /** Feuert den aktuell einzigen geplanten Timer (der Sammler plant stets genau einen). */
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

  it('öffnet bei EINEM Signal genau einmal mit dessen Referenz', () => {
    const z = new FakeZeitgeber();
    const geoeffnet: string[] = [];
    const s = new LogOeffnungsSammler(400, (ref) => geoeffnet.push(ref), z);
    s.melde('sess-A');
    expect(geoeffnet).toEqual([]); // erst am Ende des Ruhefensters
    z.feuere();
    expect(geoeffnet).toEqual(['sess-A']);
  });

  it('fasst einen Burst mehrerer gleichzeitig endender Sessions zu GENAU EINEM Öffnen zusammen', () => {
    const z = new FakeZeitgeber();
    const geoeffnet: string[] = [];
    const s = new LogOeffnungsSammler(400, (ref) => geoeffnet.push(ref), z);
    // Fünf Sessions enden im selben Fenster — genau der verbotene „5 Finder-Fenster"-Fall.
    s.melde('sess-1');
    s.melde('sess-2');
    s.melde('sess-3');
    s.melde('sess-4');
    s.melde('sess-5');
    expect(z.anzahlGeplant).toBe(1); // trailing debounce: immer nur EIN Timer offen
    z.feuere();
    expect(geoeffnet).toEqual(['sess-1']); // genau EIN Fenster, die zuerst gemeldete Referenz
  });

  it('behandelt getrennte Bursts als getrennte Öffnungen', () => {
    const z = new FakeZeitgeber();
    const geoeffnet: string[] = [];
    const s = new LogOeffnungsSammler(400, (ref) => geoeffnet.push(ref), z);
    s.melde('sess-A');
    z.feuere();
    s.melde('sess-B');
    z.feuere();
    expect(geoeffnet).toEqual(['sess-A', 'sess-B']);
  });

  it('cancel verwirft eine anstehende Öffnung (kein Öffnen nach Unmount)', () => {
    const z = new FakeZeitgeber();
    const geoeffnet: string[] = [];
    const s = new LogOeffnungsSammler(400, (ref) => geoeffnet.push(ref), z);
    s.melde('sess-A');
    s.cancel();
    expect(z.anzahlGeplant).toBe(0);
    expect(geoeffnet).toEqual([]);
  });

  it('startet nach dem Feuern einen frischen Burst (erste Referenz wird zurückgesetzt)', () => {
    const z = new FakeZeitgeber();
    const geoeffnet: string[] = [];
    const s = new LogOeffnungsSammler(400, (ref) => geoeffnet.push(ref), z);
    s.melde('sess-1');
    s.melde('sess-2');
    z.feuere();
    s.melde('sess-9');
    z.feuere();
    expect(geoeffnet).toEqual(['sess-1', 'sess-9']);
  });
});

describe('Ehrliche Textbausteine (korrekt-offen)', () => {
  it('benennt die Erkennung als best-effort-Heuristik', () => {
    expect(AUFZEICHNUNG_TEXTE.pickerEinleitung.toLowerCase()).toContain('best-effort');
    expect(AUFZEICHNUNG_TEXTE.liveEinleitung.toLowerCase()).toContain('heuristik');
  });

  it('formuliert die Aufzeichnungs-Grenze neutral und nicht rückwirkend', () => {
    const t = AUFZEICHNUNG_TEXTE.aktivierenErklaerung;
    expect(t).toContain('ab der nächsten Aktion');
    expect(t).toContain('nicht rückwirkend');
    // NICHT die falsche sichere Zusage „erst nach Neustart".
    expect(t).not.toContain('erst nach Neustart');
  });

  it('popupFrage nennt das Projekt und bleibt korrekt-offen', () => {
    const f = popupFrage('meinprojekt');
    expect(f).toContain('meinprojekt');
    expect(f).toContain('nicht rückwirkend');
    expect(f).not.toContain('erst nach Neustart');
  });

  it('autoOpen-Text bleibt lokal-ehrlich', () => {
    expect(AUFZEICHNUNG_TEXTE.autoOpenErklaerung).toContain('lokalen Audit-Akte');
    expect(AUFZEICHNUNG_TEXTE.autoOpenErklaerung.toLowerCase()).toContain(
      'nichts verlässt den rechner',
    );
  });
});
