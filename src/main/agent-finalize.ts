/**
 * Reiner Detektor neu finalisierter Sessions — ohne Electron-/
 * fs.watch-Import, damit die Logik unter vitest prüfbar ist.
 *
 * Zweck (Auto-Öffnen bei Sitzungsende): Der Datei-Watcher (`live-register.ts`)
 * baut bei jeder Änderung einen Session-Schnappschuss. Dieser Tracker meldet je
 * Tick, welche aufgezeichneten Sessions SEIT dem letzten Tick NEU finalisiert
 * wurden (finalized_at gesetzt), damit der Aufrufer deren Log-Ordner öffnen bzw.
 * ein Renderer-Ereignis senden kann.
 *
 * WICHTIG (kein Auto-Öffnen historischer Sessions): Der ERSTE Tick etabliert nur
 * die Baseline (alle bereits finalisierten Sessions) und meldet NICHTS — sonst
 * würde beim App-Start jeder alte, längst finalisierte Log-Ordner aufspringen.
 */

/** Minimale Sicht auf eine Session für die Finalisierungs-Erkennung. */
export interface FinalizeInput {
  /** Stabile Session-Referenz. */
  ref: string;
  /** Ist die Session finalisiert (finalized_at gesetzt)? */
  finalized: boolean;
}

export class FinalizeTracker {
  /** null = Baseline noch nicht etabliert (erster Tick). */
  private bekannt: Set<string> | null = null;

  /**
   * Verarbeitet den aktuellen Session-Stand und liefert die Referenzen der SEIT
   * dem letzten Aufruf NEU finalisierten Sessions. Erster Aufruf: nur Baseline,
   * Rückgabe leer.
   */
  update(sessions: readonly FinalizeInput[]): string[] {
    const finalisiert = new Set<string>();
    for (const s of sessions) {
      if (s.finalized) {
        finalisiert.add(s.ref);
      }
    }
    if (this.bekannt === null) {
      this.bekannt = finalisiert; // Baseline — kein Auto-Öffnen historischer Sessions
      return [];
    }
    const neu: string[] = [];
    for (const ref of finalisiert) {
      if (!this.bekannt.has(ref)) {
        neu.push(ref);
      }
    }
    this.bekannt = finalisiert;
    return neu;
  }
}
