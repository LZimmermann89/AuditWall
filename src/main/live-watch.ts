/**
 * Reine Live-Beobachtungs-Logik des Main-Prozesses — ohne Electron- und
 * ohne `fs.watch`-Import, damit Entprellung, Schnappschuss-Aggregation und die
 * Pfad-Leck-Prüfung unter vitest ohne ein Electron-Fenster testbar sind.
 *
 * Der Electron-/Dateisystem-seitige Kleber (`live-register.ts`) verdrahtet diese
 * Bausteine mit `fs.watch(resolveAuditRoot(), { recursive: true })` und
 * `webContents.send`.
 */

import type { SessionsSnapshot } from '../shared/types.js';
import { listSessionItems } from './audit-service.js';

/** Zeitgeber-Abstraktion, damit die Entprellung mit injizierten Timern testbar ist. */
export interface Zeitgeber {
  set(callback: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

/** Standard-Zeitgeber (Node/Electron `setTimeout`/`clearTimeout`). */
export const echterZeitgeber: Zeitgeber = {
  set: (callback, ms) => setTimeout(callback, ms),
  clear: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
};

/**
 * Entpreller gegen Ereignis-Stürme von `fs.watch`: viele `trigger()`-Aufrufe
 * innerhalb des Zeitfensters lösen die Aktion GENAU EINMAL am Ende der Ruhe aus
 * (trailing debounce). `cancel()` verwirft einen anstehenden Aufruf (Teardown,
 * kein Leak). ohne Wanduhr — der Zeitgeber ist injizierbar.
 *
 * Optionales `maxWaitMs`: Obergrenze gegen Aushungerung. Ohne sie würde ein
 * ununterbrochener Sturm (Abstände < `delayMs`) das Ruhefenster endlos neu
 * starten und die Aktion NIE auslösen. Mit `maxWaitMs` wird spätestens diese
 * Zeit nach dem ERSTEN Trigger eines Bursts einmal ausgelöst — auch wenn weiter
 * Ereignisse eintreffen (garantierte Live-Auslieferung unter Dauerlast).
 */
export class Debouncer {
  private handle: unknown = null;
  private maxHandle: unknown = null;

  constructor(
    private readonly delayMs: number,
    private readonly aktion: () => void,
    private readonly zeitgeber: Zeitgeber = echterZeitgeber,
    private readonly maxWaitMs?: number,
  ) {}

  /** Meldet ein Ereignis; startet/erneuert das Ruhezeitfenster. */
  trigger(): void {
    if (this.handle !== null) {
      this.zeitgeber.clear(this.handle);
    }
    this.handle = this.zeitgeber.set(() => this.feuere(), this.delayMs);
    // Max-Wait-Timer nur beim ERSTEN Trigger eines Bursts starten und NICHT bei
    // Folge-Triggern zurücksetzen — so ist die Auslösung nach oben begrenzt.
    if (this.maxWaitMs !== undefined && this.maxHandle === null) {
      this.maxHandle = this.zeitgeber.set(() => this.feuere(), this.maxWaitMs);
    }
  }

  /** Löst die Aktion aus und räumt beide Timer ab (nächster Burst startet frisch). */
  private feuere(): void {
    if (this.handle !== null) {
      this.zeitgeber.clear(this.handle);
      this.handle = null;
    }
    if (this.maxHandle !== null) {
      this.zeitgeber.clear(this.maxHandle);
      this.maxHandle = null;
    }
    this.aktion();
  }

  /** Verwirft einen anstehenden Aufruf (idempotent). */
  cancel(): void {
    if (this.handle !== null) {
      this.zeitgeber.clear(this.handle);
      this.handle = null;
    }
    if (this.maxHandle !== null) {
      this.zeitgeber.clear(this.maxHandle);
      this.maxHandle = null;
    }
  }

  /** Nur für Tests/Diagnose: steht ein Aufruf aus? */
  get anstehend(): boolean {
    return this.handle !== null || this.maxHandle !== null;
  }
}

/**
 * Baut den Live-Schnappschuss aller Sessions unter `root` (fail-safe — kaputte
 * Einzel-Sessions werden von `listSessionItems`/den Store-Helfern bereits als
 * `manifestOk:false`/leere Events verarbeitet und stürzen NICHT ab).
 *
 * `revision` ist ein monoton steigender Zähler des Aufrufers (kein Zeitstempel),
 * damit die Nutzlast deterministisch bleibt. Enthält ausschließlich redigierte
 * {@link SessionListItem}-Werte ohne absolute Pfade.
 */
export function buildSessionsSnapshot(root: string, revision: number): SessionsSnapshot {
  return { revision, sessions: listSessionItems(root, null) };
}

/** Ersatztext für einen defensiv redigierten, pfad-verdächtigen String-Wert. */
export const PFAD_REDIGIERT = '[redigiert]';

/**
 * Prädikat: sieht `s` wie ein absoluter Pfad aus oder enthält es den (privaten)
 * Audit-Wurzelpfad? `rootNormalisiert` ist die trailing-Slash-bereinigte Wurzel.
 */
function istPfadVerdaechtig(s: string, rootNormalisiert: string): boolean {
  const istPosixAbsolut = s.startsWith('/');
  const istWindowsAbsolut = /^[A-Za-z]:[/\\]/.test(s);
  const enthaeltRoot = rootNormalisiert !== '' && s.includes(rootNormalisiert);
  return istPosixAbsolut || istWindowsAbsolut || enthaeltRoot;
}

/**
 * Sammelt alle String-Werte einer serialisierbaren Struktur, die wie ein
 * absoluter Pfad aussehen oder den (privaten) Audit-Wurzelpfad enthalten.
 * Dient als Diagnose/Prüfung für die Push-Nutzlast (KEIN Datenleck
 * absoluter Pfade an den Renderer). Leeres Ergebnis = sauber.
 */
export function findeAbsolutePfade(wert: unknown, root: string): string[] {
  const treffer: string[] = [];
  const rootNormalisiert = root.replace(/[/\\]+$/, '');

  const besuche = (knoten: unknown): void => {
    if (typeof knoten === 'string') {
      if (istPfadVerdaechtig(knoten, rootNormalisiert)) {
        treffer.push(knoten);
      }
      return;
    }
    if (Array.isArray(knoten)) {
      for (const eintrag of knoten) {
        besuche(eintrag);
      }
      return;
    }
    if (knoten !== null && typeof knoten === 'object') {
      for (const eintrag of Object.values(knoten as Record<string, unknown>)) {
        besuche(eintrag);
      }
    }
  };

  besuche(wert);
  return treffer;
}

/**
 * Fail-closed-REDAKTION statt fail-closed-Verwerfen: liefert einen Deep-Clone der
 * Nutzlast, in dem jeder pfad-verdächtige String-Wert (absoluter Pfad ODER der
 * Audit-Wurzelpfad) durch {@link PFAD_REDIGIERT} ersetzt ist — die Struktur
 * bleibt erhalten.
 *
 * Grund (zugleich Kern-Anforderung
 * „viele parallele Sessions LIVE"): Mehrere der Schnappschuss-Felder (agentName,
 * agentModel, sessionId/ref) sind ungeprüfte Freitextwerte aus manifest.json. Ein
 * einziges manipuliertes Manifest mit z. B. agent.name="/opt/agent" darf NICHT
 * den gesamten Live-Push für ALLE Sessions still lahmlegen. Statt die komplette
 * Nutzlast zu verwerfen, wird nur der betroffene Wert geschwärzt; alle (auch die
 * gültigen, laufenden) Sessions bleiben live sichtbar.
 */
export function redigiereAbsolutePfade<T>(wert: T, root: string): T {
  const rootNormalisiert = root.replace(/[/\\]+$/, '');

  const abbilden = (knoten: unknown): unknown => {
    if (typeof knoten === 'string') {
      return istPfadVerdaechtig(knoten, rootNormalisiert) ? PFAD_REDIGIERT : knoten;
    }
    if (Array.isArray(knoten)) {
      return knoten.map(abbilden);
    }
    if (knoten !== null && typeof knoten === 'object') {
      const ergebnis: Record<string, unknown> = {};
      for (const [schluessel, eintrag] of Object.entries(knoten as Record<string, unknown>)) {
        ergebnis[schluessel] = abbilden(eintrag);
      }
      return ergebnis;
    }
    return knoten;
  };

  return abbilden(wert) as T;
}
