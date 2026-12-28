/**
 * Electron-/Dateisystem-Kleber der Live-Aktualisierung — verdrahtet den reinen
 * Baukasten aus `live-watch.ts` mit `fs.watch` und dem dedizierten Push-Kanal.
 * Importiert Electron und wird daher NICHT unter vitest geladen; die prüfbare
 * Logik (Entprellung, Aggregation, Pfad-Leck-Prüfung) liegt in `live-watch.ts`.
 *
 * Datenfluss (sicher, ein einziger Push-Kanal):
 *   1. Renderer abonniert  → `ipcMain.on(subscribe)` → Watcher an + Erst-Snapshot.
 *   2. `fs.watch(root, { recursive:true })` meldet Änderungen → entprellt (200 ms)
 *      → Schnappschuss neu aufgebaut (fail-safe) → `webContents.send(push, …)`.
 *   3. Renderer meldet ab / Fenster wird zerstört → Watcher + Listener sauber
 *      abgebaut (kein Leak, kein doppeltes Registrieren).
 *
 * Der Watcher liefert dem Renderer ausschließlich bereits redigierte Metadaten;
 * eine Defense-in-depth-Prüfung verwirft eine Nutzlast mit absoluten Pfaden.
 */

import { watch, type FSWatcher } from 'node:fs';

import { ipcMain, type IpcMainEvent, type WebContents } from 'electron';

import { LIVE } from '../shared/channels.js';
import {
  Debouncer,
  buildSessionsSnapshot,
  echterZeitgeber,
  redigiereAbsolutePfade,
} from './live-watch.js';

/** Entprellungsfenster gegen Ereignis-Stürme (fs.watch feuert je Änderung mehrfach). */
const ENTPRELLUNG_MS = 200;

/**
 * Obergrenze der Entprellung: Auch unter Dauerlast (viele parallele Sessions, die
 * ununterbrochen in Abständen < 200 ms schreiben) MUSS spätestens nach dieser Zeit
 * ein Schnappschuss ausgeliefert werden — sonst würde das Ruhefenster endlos neu
 * gestartet (Aushungerung) und die Live-Ansicht friert genau unter der Last ein,
 * für die sie gebaut ist (Kern-Anforderung „LIVE ohne Neuladen").
 */
const MAX_ENTPRELLUNG_MS = 1000;

/**
 * Registriert die Live-Beobachtung für genau ein Fenster (`sender`). Liefert eine
 * Teardown-Funktion; sie wird zusätzlich automatisch beim Zerstören des Fensters
 * aufgerufen. Mehrfaches Teardown ist idempotent.
 */
export function registerLiveWatch(sender: WebContents, root: string): () => void {
  let revision = 0;
  let watcher: FSWatcher | null = null;
  let abgebaut = false;
  // Referenzzählung: mehrere Views (Session-Liste + Timeline) abonnieren denselben
  // Kanal gleichzeitig. Der Watcher läuft ab dem ersten Abo und wird erst beim
  // letzten Abmelden abgebaut — so reißt das Abmelden EINER View die andere nicht ab.
  let abos = 0;

  const sendeSnapshot = (): void => {
    if (abgebaut || sender.isDestroyed()) {
      return;
    }
    revision += 1;
    let snapshot;
    try {
      snapshot = buildSessionsSnapshot(root, revision);
    } catch {
      return; // fail-safe: Lesefehler stürzt weder Main noch Renderer ab
    }
    // Defense-in-depth (NIE absolute Pfade an den Renderer): pfad-
    // verdächtige Freitextwerte (agentName/agentModel/sessionId aus dem Manifest)
    // werden REDIGIERT, nicht der gesamte Push verworfen — ein einziges
    // manipuliertes Manifest darf den Live-Kanal für ALLE Sessions nicht lahmlegen.
    sender.send(LIVE.pushSessions, redigiereAbsolutePfade(snapshot, root));
  };

  const debouncer = new Debouncer(
    ENTPRELLUNG_MS,
    sendeSnapshot,
    echterZeitgeber,
    MAX_ENTPRELLUNG_MS,
  );

  function stoppeWatcher(): void {
    debouncer.cancel();
    if (watcher !== null) {
      try {
        watcher.close();
      } catch {
        // Schließen eines bereits toten Watchers ignorieren.
      }
      watcher = null;
    }
  }

  const starteWatcher = (): void => {
    if (watcher !== null || abgebaut) {
      return; // kein doppeltes Registrieren
    }
    try {
      watcher = watch(root, { recursive: true }, () => debouncer.trigger());
      watcher.on('error', () => {
        // Beobachter-Fehler (Ordner verschwindet, Limit) fail-safe schlucken.
        stoppeWatcher();
      });
    } catch {
      // Root existiert (noch) nicht o. Ä. — es bleibt beim Erst-Schnappschuss.
      watcher = null;
    }
  };

  const onSubscribe = (event: IpcMainEvent): void => {
    if (event.sender !== sender) {
      return; // nur das eigene Fenster bedienen
    }
    abos += 1;
    starteWatcher();
    sendeSnapshot(); // sofortiger Erst-Schnappschuss, ohne auf Änderungen zu warten
  };

  const onUnsubscribe = (event: IpcMainEvent): void => {
    if (event.sender !== sender) {
      return;
    }
    if (abos > 0) {
      abos -= 1;
    }
    if (abos === 0) {
      stoppeWatcher(); // letztes Abo weg → Watcher sauber abbauen
    }
  };

  const teardown = (): void => {
    if (abgebaut) {
      return;
    }
    abgebaut = true;
    abos = 0;
    stoppeWatcher();
    ipcMain.removeListener(LIVE.subscribeSessions, onSubscribe);
    ipcMain.removeListener(LIVE.unsubscribeSessions, onUnsubscribe);
  };

  ipcMain.on(LIVE.subscribeSessions, onSubscribe);
  ipcMain.on(LIVE.unsubscribeSessions, onUnsubscribe);
  sender.once('destroyed', teardown);

  return teardown;
}
