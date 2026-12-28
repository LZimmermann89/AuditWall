/**
 * Renderer-Hooks für die LIVE-Agent-Funktionen (OS-Prozess-Erkennung,
 * Projekt-Aufzeichnung, App-Einstellungen). Dünne Verdrahtung über die
 * Preload-Brücke `window.auditwall`; die prüfbare Entscheidungslogik liegt rein
 * in {@link ./agentprojekte.ts}.
 *
 * Alle Hooks räumen ihre Abonnements/Listener beim Unmount sauber ab (kein Leak,
 * kein setState nach Unmount) und verwerfen veraltete Push-Nachrichten über die
 * monotone `revision`.
 */

import { useCallback, useEffect, useState } from 'preact/hooks';

import type { AppSettings, RecordableProject, RunningAgentSession } from '../shared/types.js';
import { getApi } from './api.js';

/** Ereignis am Fenster, wenn sich die Aufzeichnung eines Agenten oder Projekts geändert hat. */
export const AUFZEICHNUNG_GEAENDERT = 'auditwall:aufzeichnung-geaendert';

/** Zustand des Live-Abonnements der laufenden Sessions. */
export interface LiveRunningState {
  loading: boolean;
  error: string | null;
  sessions: RunningAgentSession[] | null;
  /** Monotone Revision des zuletzt verarbeiteten Schnappschusses. */
  revision: number;
}

const INITIAL_RUNNING: LiveRunningState = {
  loading: true,
  error: null,
  sessions: null,
  revision: 0,
};

/**
 * Abonniert den Live-Push der best-effort erkannten laufenden Sessions und
 * liefert den jeweils aktuellen Zustand. Out-of-order-Nachrichten werden über die
 * `revision` verworfen.
 */
export function useRunningSessions(): LiveRunningState {
  const [state, setState] = useState<LiveRunningState>(INITIAL_RUNNING);

  useEffect(() => {
    let aktiv = true;
    let unsubscribe: () => void = () => {};
    try {
      unsubscribe = getApi().subscribeRunningSessions((snapshot) => {
        if (!aktiv) {
          return;
        }
        setState((prev) => {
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

/** Zustand der aufzeichenbaren Projekte (Projekt-Picker). */
export interface RecordableProjectsState {
  loading: boolean;
  error: string | null;
  projects: RecordableProject[] | null;
  /** Pfad des gerade umgeschalteten Projekts (für die Knopf-Sperre), sonst null. */
  busyPfad: string | null;
  /** Lädt die Liste neu. */
  neuLaden(): void;
  /** Schaltet die Aufzeichnung eines Projekts ein/aus (Allowlist-geprüft im Main). */
  setzeAufzeichnung(projectPath: string, enabled: boolean): void;
}

/**
 * Lädt die aufzeichenbaren Projekte und stellt das Umschalten der
 * Projekt-Aufzeichnung bereit. Der `projectPath` wird im Main gegen die dort
 * berechnete Allowlist geprüft (fail-closed) — der Renderer reicht ihn nur durch.
 */
export function useRecordableProjects(): RecordableProjectsState {
  const [projects, setProjects] = useState<RecordableProject[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyPfad, setBusyPfad] = useState<string | null>(null);

  const neuLaden = useCallback((): void => {
    setLoading(true);
    getApi()
      .getRecordableProjects()
      .then((res) => {
        if (res.ok) {
          setProjects(res.data);
          setError(null);
        } else {
          setError(res.error.message);
        }
      })
      .catch((f: unknown) => setError(f instanceof Error ? f.message : String(f)))
      .finally(() => setLoading(false));
  }, []);

  const setzeAufzeichnung = useCallback((projectPath: string, enabled: boolean): void => {
    setBusyPfad(projectPath);
    getApi()
      .setProjectRecording({ projectPath, enabled })
      .then((res) => {
        if (res.ok) {
          setProjects(res.data);
          setError(null);
          window.dispatchEvent(new Event(AUFZEICHNUNG_GEAENDERT));
        } else {
          setError(res.error.message);
        }
      })
      .catch((f: unknown) => setError(f instanceof Error ? f.message : String(f)))
      .finally(() => setBusyPfad(null));
  }, []);

  useEffect(() => {
    neuLaden();
    window.addEventListener(AUFZEICHNUNG_GEAENDERT, neuLaden);
    return () => window.removeEventListener(AUFZEICHNUNG_GEAENDERT, neuLaden);
  }, [neuLaden]);

  return { loading, error, projects, busyPfad, neuLaden, setzeAufzeichnung };
}

/** Zustand der App-Einstellungen (Auto-Öffnen-Schalter). */
export interface AppSettingsState {
  loading: boolean;
  error: string | null;
  settings: AppSettings | null;
  busy: boolean;
  setzeAutoOpen(enabled: boolean): void;
}

/**
 * Lädt die App-Einstellungen (contained in der Audit-Wurzel) und stellt das
 * Umschalten von „Log-Ordner bei Sitzungsende automatisch öffnen" bereit.
 */
export function useAppSettings(): AppSettingsState {
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let aktiv = true;
    getApi()
      .getAppSettings()
      .then((res) => {
        if (!aktiv) {
          return;
        }
        if (res.ok) {
          setSettings(res.data);
          setError(null);
        } else {
          setError(res.error.message);
        }
      })
      .catch((f: unknown) => {
        if (aktiv) {
          setError(f instanceof Error ? f.message : String(f));
        }
      })
      .finally(() => {
        if (aktiv) {
          setLoading(false);
        }
      });
    return () => {
      aktiv = false;
    };
  }, []);

  const setzeAutoOpen = useCallback((enabled: boolean): void => {
    setBusy(true);
    getApi()
      .setAutoOpenLogFolder(enabled)
      .then((res) => {
        if (res.ok) {
          setSettings(res.data);
          setError(null);
        } else {
          setError(res.error.message);
        }
      })
      .catch((f: unknown) => setError(f instanceof Error ? f.message : String(f)))
      .finally(() => setBusy(false));
  }, []);

  return { loading, error, settings, busy, setzeAutoOpen };
}
