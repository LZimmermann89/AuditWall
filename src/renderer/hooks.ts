/**
 * Kleiner Async-Hook für IPC-Aufrufe. Kapselt Lade-/Fehler-/Datenzustand und
 * verwirft Ergebnisse abgebrochener Aufrufe (kein setState nach Unmount).
 */

import { useEffect, useState } from 'preact/hooks';

import type { IpcResult } from '../shared/types.js';

/** Zustand eines asynchronen IPC-Aufrufs. */
export interface AsyncState<T> {
  loading: boolean;
  error: string | null;
  data: T | null;
}

/** Optionen für {@link useIpc}. */
export interface UseIpcOptions {
  /**
   * Bei erneutem Laden (Dependency-Wechsel) die zuletzt geladenen Daten SICHTBAR
   * halten (stale-while-revalidate), statt sie auf `null` zurückzusetzen. Für
   * Live-Ansichten, die bei jedem neuen Ereignis nachladen: verhindert das
   * Weg-/Wieder-Aufblitzen der gesamten Liste (und den „Lädt …"-Screenreader-Spam)
   * — neue Daten ersetzen die alten erst, wenn sie da sind.
   */
  keepPreviousData?: boolean;
}

/** Lädt Daten über einen IPC-Aufruf und liefert den Zustand. */
export function useIpc<T>(
  loader: () => Promise<IpcResult<T>>,
  deps: readonly unknown[],
  options: UseIpcOptions = {},
): AsyncState<T> {
  const [state, setState] = useState<AsyncState<T>>({ loading: true, error: null, data: null });

  useEffect(() => {
    let aktiv = true;
    setState((prev) => ({
      loading: true,
      error: null,
      data: options.keepPreviousData ? prev.data : null,
    }));
    loader()
      .then((res) => {
        if (!aktiv) {
          return;
        }
        if (res.ok) {
          setState({ loading: false, error: null, data: res.data });
        } else {
          setState({ loading: false, error: res.error.message, data: null });
        }
      })
      .catch((fehler: unknown) => {
        if (!aktiv) {
          return;
        }
        const text = fehler instanceof Error ? fehler.message : String(fehler);
        setState({ loading: false, error: text, data: null });
      });
    return () => {
      aktiv = false;
    };
  }, deps);

  return state;
}
