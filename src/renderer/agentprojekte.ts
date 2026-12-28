/**
 * Reine Logik + Textbausteine der Agent-Überwachung:
 * Projekt-Picker, Live-Monitor, Auto-Popup-Auslösung und Auto-Öffnen-Entscheidung.
 *
 * ohne Preact-/DOM-/Electron-Abhängigkeit, damit die
 * Popup-Auslöse-Logik, die Projektlisten-Darstellung und die
 * Auto-Öffnen-Entscheidung als reine Funktionen unter vitest getestet werden
 * können (headless, ohne Electron-Fenster).
 *
 * Die Texte benennen die Erkennung offen als
 * best-effort-Heuristik (kann Sessions übersehen oder Fremdprozesse zeigen) und
 * formulieren die Aufzeichnungs-Grenze NEUTRAL — sie „greift ab der nächsten
 * Aktion bzw. spätestens nach Neustart der Session, nicht rückwirkend". Es wird
 * NICHT fälschlich behauptet, die Aufzeichnung greife „erst nach Neustart".
 */

import type { AppSettings, RecordableProject, RunningAgentSession } from '../shared/types.js';

// ---------------------------------------------------------------------------
// Auto-Popup-Auslöse-Logik
//
// Ziel: Taucht eine NEUE laufende Session in einem Projekt auf, dessen
// Aufzeichnung AUS ist, soll genau EIN Popup erscheinen. KEIN Popup für bereits
// aufgezeichnete Projekte, KEIN Popup für dauerhaft ignorierte Projekte („nie"),
// und KEIN erneutes Popup für ein Projekt, das in dieser Laufzeit bereits
// behandelt wurde (kein Nerven).
// ---------------------------------------------------------------------------

/** Ein Projekt, für das ein Aufzeichnungs-Popup angeboten wird. */
export interface PopupKandidat {
  projectPath: string;
  projectName: string;
}

/**
 * Wählt aus den aktuell laufenden Sessions das Projekt für ein
 * Aufzeichnungs-Popup: die erste Session, die (a) NICHT aufgezeichnet wird,
 * (b) NICHT dauerhaft ignoriert ist und (c) in dieser Laufzeit noch nicht
 * behandelt wurde. Sonst `null`.
 */
export function ermittlePopupKandidat(
  sessions: readonly RunningAgentSession[],
  bereitsBehandelt: ReadonlySet<string>,
  dauerhaftIgnoriert: ReadonlySet<string>,
): PopupKandidat | null {
  for (const s of sessions) {
    if (s.recording) {
      continue; // bereits aufgezeichnet → kein Popup
    }
    if (dauerhaftIgnoriert.has(s.projectPath)) {
      continue; // „nie für dieses Projekt" gemerkt → kein Popup
    }
    if (bereitsBehandelt.has(s.projectPath)) {
      continue; // in dieser Laufzeit schon behandelt → nicht erneut nerven
    }
    return { projectPath: s.projectPath, projectName: s.projectName };
  }
  return null;
}

/**
 * Zustand der Auto-Popup-Zustandsmaschine (rein, ohne Seiteneffekt). Wird von der
 * App-weiten Überwachung gehalten; `betrachtet`/`ignoriert` verhindern
 * wiederholtes Auslösen.
 */
export interface PopupZustand {
  /** Projekt, für das gerade ein Popup offen ist (oder `null`). */
  offen: PopupKandidat | null;
  /** In dieser Laufzeit bereits behandelte Projekte (kein erneutes Popup). */
  behandelt: ReadonlySet<string>;
  /** Dauerhaft ignorierte Projekte („nie für dieses Projekt"). */
  ignoriert: ReadonlySet<string>;
}

/** Erzeugt einen Anfangszustand (optional mit vorab bekannten „nie"-Projekten). */
export function initialerPopupZustand(ignoriert: ReadonlySet<string> = new Set()): PopupZustand {
  return { offen: null, behandelt: new Set(), ignoriert: new Set(ignoriert) };
}

/**
 * Reagiert rein auf einen neuen Live-Schnappschuss: Ist gerade kein Popup offen
 * und gibt es einen Kandidaten (neues Aus-Projekt), wird das Popup geöffnet und
 * das Projekt als behandelt vermerkt. Sonst bleibt der Zustand unverändert.
 */
export function beiSnapshot(
  zustand: PopupZustand,
  sessions: readonly RunningAgentSession[],
): PopupZustand {
  if (zustand.offen !== null) {
    return zustand; // es ist bereits ein Popup offen — nicht überlagern
  }
  const kandidat = ermittlePopupKandidat(sessions, zustand.behandelt, zustand.ignoriert);
  if (kandidat === null) {
    return zustand;
  }
  const behandelt = new Set(zustand.behandelt);
  behandelt.add(kandidat.projectPath);
  return { ...zustand, offen: kandidat, behandelt };
}

/**
 * „Nicht jetzt" bzw. Popup geschlossen: schließt das Popup. Das Projekt bleibt
 * als behandelt vermerkt (kein sofortiges erneutes Popup), wird aber NICHT
 * dauerhaft ignoriert.
 */
export function popupSchliessen(zustand: PopupZustand): PopupZustand {
  return { ...zustand, offen: null };
}

/**
 * „Nie für dieses Projekt": schließt das Popup und merkt das Projekt dauerhaft
 * als ignoriert (auch bei späterem Neustart, wenn persistiert).
 */
export function popupNieMehr(zustand: PopupZustand, projectPath: string): PopupZustand {
  const ignoriert = new Set(zustand.ignoriert);
  ignoriert.add(projectPath);
  return { ...zustand, offen: null, ignoriert };
}

// ---------------------------------------------------------------------------
// Auto-Öffnen-Entscheidung (Log-Ordner bei Sitzungsende)
// ---------------------------------------------------------------------------

/**
 * Reine Entscheidung, ob der Log-Ordner bei Sitzungsende geöffnet werden soll —
 * hängt allein an der App-Einstellung. Unbekannter Status (`null`) ⇒ nicht öffnen
 * (fail-safe, keine ungewollte Aktion).
 */
export function sollLogOrdnerOeffnen(settings: AppSettings | null): boolean {
  return settings !== null && settings.autoOpenLogFolderOnFinalize;
}

/**
 * Zeitgeber-Abstraktion für den {@link LogOeffnungsSammler}, damit die
 * Burst-Zusammenfassung mit injizierten Timern headless (ohne DOM/Electron)
 * testbar ist. Eigenständig (kein Import aus dem Main-Prozess).
 */
export interface SammelZeitgeber {
  set(callback: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

/** Standard-Zeitgeber (`setTimeout`/`clearTimeout`) für den Produktivbetrieb. */
export const echterSammelZeitgeber: SammelZeitgeber = {
  set: (callback, ms) => setTimeout(callback, ms),
  clear: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
};

/**
 * Standard-Sammelfenster (ms) für das Zusammenfassen gleichzeitig endender
 * Sessions. Etwas größer als die Finalisierungs-Entprellung im Main
 * (FINALIZE_ENTPRELLUNG_MS = 300 ms), damit auch zwei dicht aufeinanderfolgende
 * Watcher-Ticks EINES Bursts noch zu genau einem Öffnen verschmelzen.
 */
export const LOG_OEFFNUNG_FENSTER_MS = 400;

/**
 * Fasst die `sessionFinalized`-Signale EINES Bursts zusammen und öffnet
 * höchstens EINEN Log-Ordner — nicht je gleichzeitig endender Session ein
 * eigenes Finder-Fenster („nicht 5 Finder-Fenster bei 5
 * gleichzeitigen Enden"). Mehrere Signale innerhalb des Ruhefensters lösen die
 * Aktion GENAU EINMAL am Ende der Ruhe aus (trailing debounce) und übergeben die
 * ZUERST gemeldete Session-Referenz des Bursts (deterministisch). Weit
 * auseinanderliegende Sitzungsenden bilden getrennte Bursts und öffnen je einen
 * Ordner. `cancel()` verwirft eine anstehende Öffnung (Unmount/Teardown — kein
 * Leak, kein Öffnen nach dem Abmelden). ohne Wanduhr — Zeitgeber
 * injizierbar.
 */
export class LogOeffnungsSammler {
  private handle: unknown = null;
  private ersteRef: string | null = null;

  constructor(
    private readonly fensterMs: number,
    private readonly oeffne: (sessionRef: string) => void,
    private readonly zeitgeber: SammelZeitgeber = echterSammelZeitgeber,
  ) {}

  /** Meldet ein Sitzungsende; merkt sich die ERSTE Referenz und (er)öffnet das Ruhefenster. */
  melde(sessionRef: string): void {
    if (this.ersteRef === null) {
      this.ersteRef = sessionRef;
    }
    if (this.handle !== null) {
      this.zeitgeber.clear(this.handle);
    }
    this.handle = this.zeitgeber.set(() => this.feuere(), this.fensterMs);
  }

  /** Öffnet am Ende der Ruhe genau einmal den Ordner der zuerst gemeldeten Session. */
  private feuere(): void {
    const ref = this.ersteRef;
    this.handle = null;
    this.ersteRef = null;
    if (ref !== null) {
      this.oeffne(ref);
    }
  }

  /** Verwirft eine anstehende Öffnung (idempotent). */
  cancel(): void {
    if (this.handle !== null) {
      this.zeitgeber.clear(this.handle);
      this.handle = null;
    }
    this.ersteRef = null;
  }
}

// ---------------------------------------------------------------------------
// Projektlisten-Darstellung/Status (Projekt-Picker)
// ---------------------------------------------------------------------------

/**
 * Status-Text eines Projekts — NICHT nur über Farbe kommuniziert
 * (WCAG 2.2 AA, 1.4.1): Aufzeichnungs- UND Laufzustand als Worte.
 */
export function projektStatusText(p: RecordableProject): string {
  const aufz = p.recording
    ? 'wird aufgezeichnet'
    : p.broken
      ? 'Aufzeichnung unterbrochen, der eingetragene Hook startet nicht mehr'
      : 'nicht aufgezeichnet';
  const lauf = p.running ? 'Session läuft gerade' : 'keine laufende Session';
  return `${aufz} · ${lauf}`;
}

/** Aria-Beschriftung des Aufzeichnungs-Schalters eines Projekts. */
export function projektSchalterAria(p: RecordableProject): string {
  return p.recording
    ? `Aufzeichnung für Projekt ${p.projectName} ausschalten`
    : `Aufzeichnung für Projekt ${p.projectName} einschalten`;
}

/**
 * Sortiert Projekte stabil für die Anzeige: laufende zuerst, dann aufzeichnende,
 * danach alphabetisch nach Anzeigenamen (deterministisch, ohne Wanduhr).
 */
export function sortiereProjekte(projekte: readonly RecordableProject[]): RecordableProject[] {
  return [...projekte].sort((a, b) => {
    if (a.running !== b.running) {
      return a.running ? -1 : 1;
    }
    if (a.recording !== b.recording) {
      return a.recording ? -1 : 1;
    }
    if (a.projectName !== b.projectName) {
      return a.projectName < b.projectName ? -1 : 1;
    }
    return a.projectPath < b.projectPath ? -1 : a.projectPath > b.projectPath ? 1 : 0;
  });
}

/** Zählt die Projekte, deren Aufzeichnung aktiv ist. */
export function zaehleAufgezeichnet(projekte: readonly RecordableProject[]): number {
  let n = 0;
  for (const p of projekte) {
    if (p.recording) {
      n += 1;
    }
  }
  return n;
}

// ---------------------------------------------------------------------------
// Live-Monitor-Darstellung
// ---------------------------------------------------------------------------

/** Status-Wort einer laufenden Session (nicht nur Farbe). */
export function laufendeStatusText(s: RunningAgentSession): string {
  return s.recording ? 'wird aufgezeichnet' : 'nicht aufgezeichnet';
}

/** Aria-Beschriftung einer laufenden Session (ein Satz für Screenreader). */
export function laufendeAriaLabel(s: RunningAgentSession): string {
  return `Session in Projekt ${s.projectName}: ${laufendeStatusText(s)}.`;
}

/**
 * Ansage-Text (aria-live) für die Live-Zahl laufender Sessions — knapp,
 * damit Screenreader nicht überflutet werden.
 */
export function laufendeZusammenfassung(sessions: readonly RunningAgentSession[]): string {
  const n = sessions.length;
  if (n === 0) {
    return 'Aktuell wird keine Claude-Code-Session erkannt.';
  }
  const nicht = sessions.filter((s) => !s.recording).length;
  const kopf = n === 1 ? '1 laufende Session erkannt' : `${n} laufende Sessions erkannt`;
  if (nicht === 0) {
    return `${kopf}: alle werden aufgezeichnet.`;
  }
  const rest =
    nicht === 1 ? '1 davon wird nicht aufgezeichnet' : `${nicht} davon werden nicht aufgezeichnet`;
  return `${kopf}: ${rest}.`;
}

// ---------------------------------------------------------------------------
// Persistenz der „nie für dieses Projekt"-Menge (fail-safe, rein lokal)
//
// Speichert AUSSCHLIESSLICH im lokalen `localStorage` des gesandboxten Renderers
// (kein Netz, kein Konto). Die Projektpfade sind dem Renderer über
// getRecordableProjects ohnehin bekannt — es entsteht KEIN neuer Pfad-Leak.
// ---------------------------------------------------------------------------

/** Schlüssel der persistenten „nie aufzeichnen"-Menge. */
export const IGNORE_MARKER_SCHLUESSEL = 'auditwall.aufzeichnung.ignoriert';

/** Kleiner, einspritzbarer Persistenz-Adapter für die „nie"-Menge (testbar). */
export interface IgnoreSpeicher {
  /** Liest die dauerhaft ignorierten Projektpfade (fail-safe: leer bei Fehler). */
  lesen(): Set<string>;
  /** Schreibt die dauerhaft ignorierten Projektpfade. */
  schreiben(pfade: ReadonlySet<string>): void;
}

/**
 * `localStorage`-gestützte „nie"-Menge für den Renderer. Alle Zugriffe sind
 * fail-safe gekapselt (fehlender/gesperrter/kaputter Storage ⇒ leere Menge, kein
 * Wurf) — im Zweifel erscheint das Popup eben erneut (harmlos), statt die App zu
 * stören.
 */
export function localStorageIgnore(): IgnoreSpeicher {
  return {
    lesen(): Set<string> {
      try {
        const roh = window.localStorage.getItem(IGNORE_MARKER_SCHLUESSEL);
        if (roh === null) {
          return new Set();
        }
        const parsed: unknown = JSON.parse(roh);
        if (!Array.isArray(parsed)) {
          return new Set();
        }
        return new Set(parsed.filter((x): x is string => typeof x === 'string'));
      } catch {
        return new Set();
      }
    },
    schreiben(pfade: ReadonlySet<string>): void {
      try {
        window.localStorage.setItem(IGNORE_MARKER_SCHLUESSEL, JSON.stringify([...pfade]));
      } catch {
        // Persistenz nicht verfügbar — kein Fehler nach außen (harmlos).
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Ehrliche Textbausteine (deutsch, einfache Sprache)
// ---------------------------------------------------------------------------

/**
 * Zentrale, Textbausteine der Agent-Überwachung. Der Test
 * {@link ./agentprojekte.test.ts} sichert die Kernaussagen ab (best-effort,
 * „nicht rückwirkend", „ab der nächsten Aktion" — und dass NICHT „erst nach
 * Neustart" als sichere Zusage behauptet wird).
 */
export const AUFZEICHNUNG_TEXTE = {
  pickerEinleitung:
    'Wähle die Projekte, deren Claude-Code-Sessions aufgezeichnet werden sollen. ' +
    'Die Erkennung ist eine Heuristik (best-effort). Sie kann laufende Sessions ' +
    'übersehen oder Fremdprozesse anzeigen.',
  /**
   * Kurz-Erklärung des Aufzeichnungs-Schalters (korrekt-offen). Greift
   * NEUTRAL: „ab der nächsten Aktion bzw. spätestens nach Neustart der Session",
   * niemals „erst nach Neustart" als sichere Zusage.
   */
  aktivierenErklaerung:
    'Aktiviert die Aufzeichnung für dieses Projekt. Sie greift ab der nächsten ' +
    'Aktion bzw. spätestens nach einem Neustart der Session, nicht rückwirkend ' +
    '(bereits gelaufene Aktionen einer bereits laufenden Session fehlen).',
  liveEinleitung:
    'Aktuell laufende Claude-Code-Sessions, best-effort erkannt über die ' +
    'Prozessliste. Diese Heuristik kann Sessions übersehen oder Fremdprozesse ' +
    'anzeigen.',
  autoOpenErklaerung:
    'Öffnet den lokalen Log-Ordner automatisch, sobald eine aufgezeichnete ' +
    'Session abgeschlossen ist. Es wird ausschließlich ein Ordner innerhalb der ' +
    'lokalen Audit-Akte geöffnet. Nichts verlässt den Rechner.',
  autoOpenSchalter: 'Log-Ordner bei Sitzungsende automatisch öffnen',
  popupTitel: 'Neue Claude-Code-Session erkannt',
  popupJa: 'Ja, dieses Projekt aufzeichnen',
  popupNichtJetzt: 'Nicht jetzt',
  popupNie: 'Nie für dieses Projekt',
} as const;

/** Popup-Frage (mit Projektnamen), korrekt-offen formuliert. */
export function popupFrage(projektName: string): string {
  return (
    `Neue Claude-Code-Session in „${projektName}". Aufzeichnung für dieses ` +
    'Projekt einschalten? Sie greift ab der nächsten Aktion, nicht rückwirkend.'
  );
}
