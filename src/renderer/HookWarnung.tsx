/**
 * Hinweis über jeder Ansicht, wenn eingetragene Hooks ins Leere zeigen: Nach dem
 * Verschieben der App oder dem Entfernen einer Node-Fassung zeichnet AuditWall nichts
 * mehr auf, und der Agent arbeitet trotzdem weiter. Ein Knopf trägt sie neu ein.
 */

import type { JSX } from 'preact';
import { useCallback, useEffect, useState } from 'preact/hooks';

import { getApi } from './api.js';
import {
  brauchtCodexZustimmung,
  unterbrochenText,
  unterbrocheneAufzeichnungen,
  type UnterbrocheneAufzeichnung,
} from './unterbrochen.js';
import { AUFZEICHNUNG_GEAENDERT } from './liveagenten.js';

/** Schreibt die Einträge nacheinander neu; liefert die erste Fehlermeldung oder null. */
async function trageNeuEin(
  eintraege: readonly UnterbrocheneAufzeichnung[],
): Promise<string | null> {
  for (const e of eintraege) {
    const res =
      e.art === 'agent'
        ? await getApi().setAdapterEnabled({ adapter: e.adapter, scope: e.scope, enabled: true })
        : await getApi().setProjectRecording({ projectPath: e.projectPath, enabled: true });
    if (!res.ok) return `${e.name}: ${res.error.message}`;
  }
  return null;
}

export function HookWarnung({ pausiert }: { pausiert: boolean }): JSX.Element | null {
  const [eintraege, setEintraege] = useState<UnterbrocheneAufzeichnung[]>([]);
  const [hindernis, setHindernis] = useState<string | null>(null);
  const [fehler, setFehler] = useState<string | null>(null);
  const [erledigt, setErledigt] = useState<string | null>(null);
  const [laeuft, setLaeuft] = useState(false);

  const pruefen = useCallback(async (): Promise<void> => {
    try {
      const [status, projekte] = await Promise.all([
        getApi().getSetupStatus(),
        getApi().getRecordableProjects(),
      ]);
      if (!status.ok) return;
      setHindernis(status.data.hookHindernis);
      setEintraege(unterbrocheneAufzeichnungen(status.data, projekte.ok ? projekte.data : []));
    } catch {
      // Ohne Brücke zum Hauptprozess gibt es nichts zu prüfen.
    }
  }, []);

  // Beim Start, nach der Einrichtung und nach jeder Änderung an einem Projekt.
  useEffect(() => {
    if (pausiert) return;
    void pruefen();
    const erneut = (): void => void pruefen();
    window.addEventListener(AUFZEICHNUNG_GEAENDERT, erneut);
    return () => window.removeEventListener(AUFZEICHNUNG_GEAENDERT, erneut);
  }, [pausiert, pruefen]);

  const neuEintragen = (): void => {
    setLaeuft(true);
    trageNeuEin(eintraege)
      .catch((f: unknown) => (f instanceof Error ? f.message : String(f)))
      .then((meldung) => {
        setFehler(meldung);
        if (meldung === null) {
          setErledigt(
            brauchtCodexZustimmung(eintraege)
              ? 'Die Hooks sind neu eingetragen. Gib in Codex einmal „/hooks“ ein und vertraue ' +
                  'den Einträgen, vorher führt Codex sie nicht aus.'
              : 'Die Hooks sind neu eingetragen, die Aufzeichnung läuft wieder.',
          );
        }
        window.dispatchEvent(new Event(AUFZEICHNUNG_GEAENDERT));
      })
      .finally(() => setLaeuft(false));
  };

  if (eintraege.length === 0) {
    return erledigt === null ? null : (
      <p class="hinweis hinweis--frei" role="status">
        {erledigt}
      </p>
    );
  }
  return (
    <section class="hinweis hinweis--fehler hookwarnung" role="alert" aria-label="Aufzeichnung">
      <p>
        <strong>Die Aufzeichnung ist unterbrochen: {unterbrochenText(eintraege)}.</strong> Die
        eingetragenen Hooks starten ein Programm oder Skript, das es nicht mehr gibt. Das passiert,
        wenn AuditWall oder Node.js verschoben oder entfernt wurde.
      </p>
      {hindernis !== null && <p>{hindernis}</p>}
      {fehler !== null && <p>{fehler}</p>}
      <button
        type="button"
        class="knopf knopf--primaer"
        disabled={laeuft || hindernis !== null}
        onClick={neuEintragen}
      >
        {laeuft ? 'einen Moment …' : 'Hooks neu eintragen'}
      </button>
    </section>
  );
}
