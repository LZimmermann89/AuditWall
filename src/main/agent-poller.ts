/**
 * Reiner Intervall-Poller — ohne Electron-Import und mit injizierbarem
 * {@link Zeitgeber} (aus `live-watch.ts`), damit das Zeitverhalten unter vitest
 * deterministisch prüfbar ist.
 *
 * Zweck (LIVE-PUSH der laufenden Sessions): Der `fs.watch`-Push (live-register)
 * feuert nur bei Datei-Änderungen im Audit-Ordner. Eine NEU gestartete
 * Agent-Session erzeugt aber erst mit ihrem ersten Event eine Datei — bis dahin
 * bliebe sie unsichtbar. Ein periodischer Poller ruft daher die
 * OS-Prozess-Erkennung wiederholt auf, sodass neue Sessions live auftauchen.
 *
 * Robustheit: `start()` liefert sofort einen ersten Tick und plant danach
 * rekursiv den nächsten (kein `setInterval`, damit ein langsamer Tick nicht mit
 * dem nächsten kollidiert). `stop()` bricht sauber ab und ist idempotent; nach
 * `stop()` feuert ein bereits geplanter Tick nicht mehr.
 */

import { echterZeitgeber, type Zeitgeber } from './live-watch.js';

export class RunningSessionsPoller {
  private handle: unknown = null;
  private laeuft = false;

  /**
   * @param intervalMs Abstand zwischen zwei Ticks.
   * @param tick       Auszuführende Aktion je Tick (Erkennung + Push). Ausnahmen
   *                   werden verschluckt, damit ein einzelner Fehler den Poller
   *                   nicht abreißt (Live-Ansicht bleibt robust).
   * @param zeitgeber  Injizierbarer Timer (Default: echte setTimeout/clearTimeout).
   */
  constructor(
    private readonly intervalMs: number,
    private readonly tick: () => void,
    private readonly zeitgeber: Zeitgeber = echterZeitgeber,
  ) {}

  /** Startet den Poller (sofortiger Erst-Tick + periodische Folge-Ticks). Idempotent. */
  start(): void {
    if (this.laeuft) {
      return;
    }
    this.laeuft = true;
    this.sicherTick();
    this.plane();
  }

  /** Bricht den Poller sauber ab (kein weiterer Tick). Idempotent. */
  stop(): void {
    this.laeuft = false;
    if (this.handle !== null) {
      this.zeitgeber.clear(this.handle);
      this.handle = null;
    }
  }

  /** Steht ein geplanter Tick aus? (Nur für Tests/Diagnose.) */
  get anstehend(): boolean {
    return this.handle !== null;
  }

  private plane(): void {
    this.handle = this.zeitgeber.set(() => {
      this.handle = null;
      if (!this.laeuft) {
        return; // nach stop() nicht mehr feuern
      }
      this.sicherTick();
      if (this.laeuft) {
        this.plane();
      }
    }, this.intervalMs);
  }

  private sicherTick(): void {
    try {
      this.tick();
    } catch {
      // Ein einzelner Tick-Fehler darf den Poller nicht abreißen.
    }
  }
}
