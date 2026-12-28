/**
 * Electron-/Dateisystem-Kleber der LIVE-Agent-Funktionen — verdrahtet den reinen
 * Poller (`agent-poller.ts`) und den reinen Finalisierungs-Detektor
 * (`agent-finalize.ts`) mit `webContents.send`, `ipcMain` und `fs.watch`.
 * Importiert Electron und wird daher NICHT unter vitest geladen; die prüfbare
 * Logik (Intervall-Planung, Finalisierungs-Erkennung) liegt in den reinen Modulen.
 *
 * Zwei Datenflüsse:
 *   1. LIVE-PUSH laufender Sessions: Renderer abonniert → periodischer Poller
 *      ruft die OS-Prozess-Erkennung auf und sendet `pushRunning`-Snapshots, damit
 *      NEU gestartete Sessions live auftauchen (nicht erst bei einer Datei-Änderung).
 *   2. SITZUNGSENDE-SIGNAL: ein `fs.watch` auf der Audit-Wurzel meldet (entprellt)
 *      Änderungen; wird eine aufgezeichnete Session NEU finalisiert, wird ein
 *      `sessionFinalized`-Ereignis an den Renderer gesendet. Das (per Einstellung
 *      gesteuerte) Auto-Öffnen des contained Log-Ordners übernimmt der Renderer
 *      (AgentUeberwachung.tsx) als EINZIGER Öffner — so öffnet er genau einmal.
 */

import { watch, type FSWatcher } from 'node:fs';

import { ipcMain, type IpcMainEvent, type WebContents } from 'electron';

import { AGENT_LIVE } from '../shared/channels.js';
import type { RunningSessionsSnapshot } from '../shared/types.js';
import { listRunningAgentSessions, type AgentContext } from './agent-service.js';
import { FinalizeTracker } from './agent-finalize.js';
import { RunningSessionsPoller } from './agent-poller.js';
import { listSessionItems } from './audit-service.js';
import { Debouncer, echterZeitgeber } from './live-watch.js';

/** Poll-Intervall der laufenden Sessions (ms) — best-effort-Live-Aktualisierung. */
const POLL_INTERVALL_MS = 3000;

/** Entprellung des Finalisierungs-Watchers (fs.watch feuert je Änderung mehrfach). */
const FINALIZE_ENTPRELLUNG_MS = 300;

/**
 * Registriert die LIVE-Agent-Funktionen für genau ein Fenster (`sender`). Liefert
 * eine idempotente Teardown-Funktion (zusätzlich automatisch beim Zerstören des
 * Fensters aufgerufen).
 */
export function registerAgentLive(sender: WebContents, ctx: AgentContext): () => void {
  let abgebaut = false;
  let revision = 0;
  let abos = 0;

  // --- (1) LIVE-PUSH laufender Sessions -------------------------------------

  const poller = new RunningSessionsPoller(POLL_INTERVALL_MS, () => {
    if (abgebaut || sender.isDestroyed()) {
      return;
    }
    revision += 1;
    let sessions;
    try {
      sessions = listRunningAgentSessions(ctx);
    } catch {
      return; // fail-safe: Erkennungsfehler stürzt nichts ab
    }
    const snapshot: RunningSessionsSnapshot = { revision, sessions };
    sender.send(AGENT_LIVE.pushRunning, snapshot);
  });

  const onSubscribe = (event: IpcMainEvent): void => {
    if (event.sender !== sender || abgebaut) {
      return;
    }
    abos += 1;
    poller.start(); // idempotent: erster Tick liefert sofort
  };
  const onUnsubscribe = (event: IpcMainEvent): void => {
    if (event.sender !== sender) {
      return;
    }
    if (abos > 0) {
      abos -= 1;
    }
    if (abos === 0) {
      poller.stop();
    }
  };

  // --- (2) AUTO-ÖFFNEN bei Sitzungsende -------------------------------------

  const tracker = new FinalizeTracker();
  let watcher: FSWatcher | null = null;

  const pruefeFinalisierungen = (): void => {
    if (abgebaut) {
      return;
    }
    let items;
    try {
      items = listSessionItems(ctx.root, null);
    } catch {
      return; // fail-safe
    }
    const neuFinalisiert = tracker.update(
      items.map((s) => ({ ref: s.ref, finalized: s.finalized })),
    );
    if (neuFinalisiert.length === 0) {
      return;
    }
    // Den Renderer über jede NEU finalisierte, aufgezeichnete Session informieren.
    // Das eigentliche (einstellungsgesteuerte) Auto-Öffnen des Log-Ordners
    // übernimmt AUSSCHLIESSLICH der Renderer (AgentUeberwachung.tsx), damit der
    // Ordner genau einmal geöffnet wird — kein doppeltes Öffnen. Der Renderer
    // ruft dafür den contained `openSessionLogFolder`-Kanal auf (Main prüft die
    // Audit-Wurzel weiterhin fail-closed).
    for (const ref of neuFinalisiert) {
      if (!sender.isDestroyed()) {
        sender.send(AGENT_LIVE.sessionFinalized, ref);
      }
    }
  };

  const debouncer = new Debouncer(FINALIZE_ENTPRELLUNG_MS, pruefeFinalisierungen, echterZeitgeber);

  const starteWatcher = (): void => {
    if (watcher !== null || abgebaut) {
      return;
    }
    try {
      watcher = watch(ctx.root, { recursive: true }, () => debouncer.trigger());
      watcher.on('error', () => {
        try {
          watcher?.close();
        } catch {
          // toten Watcher-Fehler ignorieren
        }
        watcher = null;
      });
    } catch {
      watcher = null; // Root existiert (noch) nicht — kein Auto-Öffnen, kein Absturz
    }
  };

  // Baseline sofort etablieren (kein Auto-Öffnen historischer Sessions) und den
  // Watcher starten, damit Sitzungsenden unabhängig vom Renderer-Abo greifen.
  pruefeFinalisierungen();
  starteWatcher();

  ipcMain.on(AGENT_LIVE.subscribeRunning, onSubscribe);
  ipcMain.on(AGENT_LIVE.unsubscribeRunning, onUnsubscribe);

  const teardown = (): void => {
    if (abgebaut) {
      return;
    }
    abgebaut = true;
    abos = 0;
    poller.stop();
    debouncer.cancel();
    if (watcher !== null) {
      try {
        watcher.close();
      } catch {
        // bereits geschlossen
      }
      watcher = null;
    }
    ipcMain.removeListener(AGENT_LIVE.subscribeRunning, onSubscribe);
    ipcMain.removeListener(AGENT_LIVE.unsubscribeRunning, onUnsubscribe);
  };

  sender.once('destroyed', teardown);
  return teardown;
}
