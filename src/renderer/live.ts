/**
 * Renderer-Hook für den Live-Push-Kanal der Session-Metadaten.
 *
 * Abonniert beim Mounten `subscribeSessions` (über die Preload-Brücke), hält den
 * jeweils neuesten Schnappschuss und meldet sich beim Unmounten sauber ab
 * (kein Listener-Leak, kein setState nach Unmount). Veraltete Nachrichten werden
 * über die monotone `revision` verworfen.
 */

import { useEffect, useState } from 'preact/hooks';

import type { SessionListItem } from '../shared/types.js';
import { getApi } from './api.js';

/** Zustand des Live-Session-Abonnements. */
export interface LiveSessionsState {
  loading: boolean;
  error: string | null;
  sessions: SessionListItem[] | null;
  /** Monotone Revision des zuletzt verarbeiteten Schnappschusses. */
  revision: number;
}

const INITIAL: LiveSessionsState = {
  loading: true,
  error: null,
  sessions: null,
  revision: 0,
};

/** Abonniert Live-Session-Updates und liefert den jeweils aktuellen Zustand. */
export function useLiveSessions(): LiveSessionsState {
  const [state, setState] = useState<LiveSessionsState>(INITIAL);

  useEffect(() => {
    let aktiv = true;
    let unsubscribe: () => void = () => {};
    try {
      unsubscribe = getApi().subscribeSessions((snapshot) => {
        if (!aktiv) {
          return;
        }
        setState((prev) => {
          // Out-of-order/verspätete Nachrichten verwerfen.
          if (snapshot.revision < prev.revision) {
            return prev;
          }
          return {
            loading: false,
            error: null,
            sessions: snapshot.sessions,
            revision: snapshot.revision,
          };
        });
      });
    } catch (fehler) {
      const text = fehler instanceof Error ? fehler.message : String(fehler);
      setState({ loading: false, error: text, sessions: null, revision: 0 });
    }
    return () => {
      aktiv = false;
      unsubscribe();
    };
  }, []);

  return state;
}
