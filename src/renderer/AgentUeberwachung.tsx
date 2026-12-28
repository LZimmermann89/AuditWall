/**
 * App-weite, immer eingehängte Agent-Überwachung.
 *
 * Diese Komponente wird — wie der Wizard — dauerhaft in der App-Shell gerendert,
 * damit sie unabhängig von der aktuellen Ansicht reagiert:
 *
 *  (3) AUTO-POPUP: Sie abonniert den Live-Push der laufenden Sessions und öffnet
 *      über die reine Auslöse-Logik ({@link ./agentprojekte.ts}) ein Popup, sobald
 *      eine NEUE Session in einem Projekt auftaucht, dessen Aufzeichnung AUS ist.
 *      Beim Öffnen wird das Fenster best-effort in den Vordergrund geholt
 *      (`window.focus()`). KEIN Popup für bereits aufgezeichnete oder dauerhaft
 *      ignorierte Projekte. Solange die Einrichtung offen ist, wartet das Popup.
 *
 *  (4) AUTO-ÖFFNEN bei Sitzungsende: Sie abonniert das `sessionFinalized`-Signal
 *      und öffnet — gesteuert über die App-Einstellung (Default an) — den lokalen
 *      Log-Ordner der finalisierten Session (contained im Main geprüft). Enden
 *      mehrere Sessions gleichzeitig, werden ihre Signale über ein kurzes Fenster
 *      ({@link ./agentprojekte.ts LogOeffnungsSammler}) zusammengefasst, sodass
 *      HÖCHSTENS EIN Fenster aufspringt (nicht fünf Finder-Fenster bei fünf
 *      gleichzeitigen Enden). Die Einstellung wird erst beim Öffnen frisch
 *      gelesen, damit ein Umschalten im Projekt-Picker sofort wirkt.
 *
 * Die Renderer-Seite ist der EINZIGE Auto-Öffner (der Main sendet nur noch das
 * Signal) — so öffnet sich der Ordner genau einmal.
 */

import type { JSX } from 'preact';
import { useCallback, useEffect, useRef, useState } from 'preact/hooks';

import { getApi } from './api.js';
import {
  beiSnapshot,
  initialerPopupZustand,
  localStorageIgnore,
  LOG_OEFFNUNG_FENSTER_MS,
  LogOeffnungsSammler,
  popupNieMehr,
  popupSchliessen,
  sollLogOrdnerOeffnen,
  type PopupZustand,
} from './agentprojekte.js';
import { AUFZEICHNUNG_GEAENDERT, useRunningSessions } from './liveagenten.js';
import { SessionPopup } from './SessionPopup.js';

export interface AgentUeberwachungProps {
  /** Hält das Popup zurück, solange ein anderer Dialog offen ist. */
  pausiert: boolean;
}

export function AgentUeberwachung({ pausiert }: AgentUeberwachungProps): JSX.Element | null {
  const { sessions } = useRunningSessions();
  const [zustand, setZustand] = useState<PopupZustand>(() =>
    initialerPopupZustand(localStorageIgnore().lesen()),
  );
  const [aufzeichnenLaeuft, setAufzeichnenLaeuft] = useState(false);
  const [aufzeichnenFehler, setAufzeichnenFehler] = useState<string | null>(null);
  // Projektpfad, für den zuletzt das Fenster in den Vordergrund geholt wurde —
  // verhindert wiederholtes Fokussieren, solange dasselbe Popup offen ist.
  const fokusFuerRef = useRef<string | null>(null);

  // (3) Bei jedem neuen Snapshot die reine Zustandsmaschine anwenden.
  useEffect(() => {
    if (sessions === null) {
      return;
    }
    setZustand((prev) => beiSnapshot(prev, sessions));
  }, [sessions]);

  // Fenster best-effort in den Vordergrund holen, sobald ein Popup NEU öffnet.
  useEffect(() => {
    if (pausiert) {
      return;
    }
    const pfad = zustand.offen?.projectPath ?? null;
    if (pfad !== null && fokusFuerRef.current !== pfad) {
      fokusFuerRef.current = pfad;
      try {
        window.focus();
      } catch {
        // Fokus best-effort — ein Fehler darf nichts abbrechen.
      }
    } else if (pfad === null) {
      fokusFuerRef.current = null;
    }
  }, [zustand.offen, pausiert]);

  // (4) Auf Sitzungsende reagieren: Bursts gleichzeitig endender Sessions über
  //     ein kurzes Fenster zusammenfassen und HÖCHSTENS EIN Fenster öffnen (nicht
  //     je Session ein eigenes Finder-Fenster). Die Einstellung wird erst BEIM
  //     Öffnen frisch gelesen, damit ein Umschalten im Projekt-Picker sofort wirkt.
  useEffect(() => {
    let api;
    try {
      api = getApi();
    } catch {
      return; // ohne Brücke (z. B. außerhalb Electron) passiert nichts
    }
    const gebundeneApi = api;
    const sammler = new LogOeffnungsSammler(LOG_OEFFNUNG_FENSTER_MS, (sessionRef) => {
      gebundeneApi
        .getAppSettings()
        .then((res) => {
          if (res.ok && sollLogOrdnerOeffnen(res.data)) {
            // Öffnet NUR den contained Log-Ordner (Main prüft die Audit-Wurzel).
            void gebundeneApi.openSessionLogFolder(sessionRef);
          }
        })
        .catch(() => {
          /* Einstellung unbekannt → nicht öffnen (fail-safe). */
        });
    });
    const abmelden = api.onSessionFinalized((sessionRef) => {
      sammler.melde(sessionRef);
    });
    return () => {
      sammler.cancel(); // anstehende Öffnung verwerfen — kein Öffnen nach Unmount
      abmelden();
    };
  }, []);

  const persistiereIgnoriert = useCallback((next: PopupZustand): void => {
    localStorageIgnore().schreiben(next.ignoriert);
  }, []);

  const offen = zustand.offen;

  const onAufzeichnen = useCallback((): void => {
    if (offen === null) {
      return;
    }
    setAufzeichnenLaeuft(true);
    getApi()
      .setProjectRecording({ projectPath: offen.projectPath, enabled: true })
      .then((res) => {
        // Bei einem Fehler bleibt das Popup offen: Sonst sähe es aus, als liefe
        // die Aufzeichnung.
        setAufzeichnenFehler(res.ok ? null : res.error.message);
        if (res.ok) {
          setZustand((prev) => popupSchliessen(prev));
          window.dispatchEvent(new Event(AUFZEICHNUNG_GEAENDERT));
        }
      })
      .catch((f: unknown) => setAufzeichnenFehler(f instanceof Error ? f.message : String(f)))
      .finally(() => setAufzeichnenLaeuft(false));
  }, [offen]);

  // Eine Fehlermeldung gehört zu dem Projekt, bei dem sie auftrat.
  useEffect(() => setAufzeichnenFehler(null), [offen?.projectPath]);

  const onNichtJetzt = useCallback((): void => {
    setZustand((prev) => popupSchliessen(prev));
  }, []);

  const onNie = useCallback((): void => {
    if (offen === null) {
      return;
    }
    const pfad = offen.projectPath;
    setZustand((prev) => {
      const next = popupNieMehr(prev, pfad);
      persistiereIgnoriert(next);
      return next;
    });
  }, [offen, persistiereIgnoriert]);

  if (offen === null || pausiert) {
    return null;
  }

  return (
    <SessionPopup
      kandidat={offen}
      onAufzeichnen={onAufzeichnen}
      onNichtJetzt={onNichtJetzt}
      onNie={onNie}
      beschaeftigt={aufzeichnenLaeuft}
      fehler={aufzeichnenFehler}
    />
  );
}
