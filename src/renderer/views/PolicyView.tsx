/**
 * View 7 — Policy-Editor (voll). Zeigt die aufgelösten Regeln (Standard +
 * policy.json), erlaubt Aktivieren/Deaktivieren und das Anpassen der Aktion und
 * schreibt die Änderungen contained nach policy.json. JEDE Speicherung erzeugt
 * ein hash-verkettetes Audit-Ereignis. Vor dem Schreiben steht ein
 * ausdrücklicher Bestätigungsschritt mit Änderungsvorschau. Ungültige Eingaben
 * werden fail-closed an der IPC-Vertrauensgrenze (Zod) abgelehnt.
 */

import type { JSX } from 'preact';
import { useEffect, useState } from 'preact/hooks';

import type { PolicyRuleView, PolicySaveResult } from '../../shared/types.js';
import { getApi } from '../api.js';
import { Fehleranzeige, Ladeanzeige } from '../components.js';
import { formatZeit } from '../format.js';
import { useIpc } from '../hooks.js';
import {
  AKTIONEN,
  aktionLabel,
  aktualisiereRegel,
  baueGespeichertePolicy,
  istAktion,
  offeneAenderungen,
} from '../policy.js';

export function PolicyView(): JSX.Element {
  const { loading, error, data } = useIpc(() => getApi().getPolicy(), []);
  const [rules, setRules] = useState<PolicyRuleView[] | null>(null);
  const [original, setOriginal] = useState<PolicyRuleView[]>([]);
  const [policyPfad, setPolicyPfad] = useState<string>('');
  const [warnings, setWarnings] = useState<string[]>([]);
  const [bestaetigen, setBestaetigen] = useState(false);
  const [speichert, setSpeichert] = useState(false);
  const [ergebnis, setErgebnis] = useState<PolicySaveResult | null>(null);
  const [saveFehler, setSaveFehler] = useState<string | null>(null);

  // Editierbaren Zustand aus den geladenen Daten übernehmen (einmalig je Ladung).
  useEffect(() => {
    if (data !== null) {
      setRules(data.rules);
      setOriginal(data.rules);
      setPolicyPfad(data.policyPfad);
      setWarnings(data.warnings);
    }
  }, [data]);

  const aenderungen = rules === null ? [] : offeneAenderungen(original, rules);

  const setRegel = (
    id: string,
    patch: Partial<Pick<PolicyRuleView, 'enabled' | 'aktion'>>,
  ): void => {
    setRules((prev) => (prev === null ? prev : aktualisiereRegel(prev, id, patch)));
    setErgebnis(null);
    setBestaetigen(false);
  };

  const speichern = (): void => {
    if (rules === null) {
      return;
    }
    setSpeichert(true);
    setSaveFehler(null);
    getApi()
      .savePolicy(baueGespeichertePolicy(rules))
      .then((res) => {
        if (res.ok) {
          setErgebnis(res.data);
          setOriginal(res.data.policy.rules);
          setRules(res.data.policy.rules);
          setWarnings(res.data.policy.warnings);
        } else {
          setSaveFehler(res.error.message);
        }
      })
      .catch((f: unknown) => setSaveFehler(f instanceof Error ? f.message : String(f)))
      .finally(() => {
        setSpeichert(false);
        setBestaetigen(false);
      });
  };

  return (
    <section aria-labelledby="titel-policy">
      <h2 id="titel-policy">Policy-Editor</h2>
      <p class="beschreibung">
        Regelwerk aus <code>{policyPfad || '.auditwall/policy.json'}</code> (Standardregeln +
        policy.json). Änderungen werden lokal geschrieben und als Audit-Ereignis protokolliert.
      </p>

      <div aria-live="polite">
        {loading && rules === null && <Ladeanzeige />}
        {error !== null && <Fehleranzeige text={error} />}
        {warnings.length > 0 && (
          <ul class="liste">
            {warnings.map((w, i) => (
              <li key={i} class="hinweis--fehler">
                {w}
              </li>
            ))}
          </ul>
        )}

        {rules !== null && (
          <>
            <div class="tabelle-scroll">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Aktiv</th>
                    <th scope="col">Regel-ID</th>
                    <th scope="col">Kategorie</th>
                    <th scope="col">Aktion</th>
                    <th scope="col">Beschreibung</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id} class={r.enabled ? undefined : 'zeile--inaktiv'}>
                      <td>
                        <label class="schalter">
                          <input
                            type="checkbox"
                            checked={r.enabled}
                            disabled={!r.standard}
                            aria-label={`Regel ${r.id} ${r.enabled ? 'deaktivieren' : 'aktivieren'}`}
                            onChange={(e) =>
                              setRegel(r.id, {
                                enabled: (e.currentTarget as HTMLInputElement).checked,
                              })
                            }
                          />
                        </label>
                      </td>
                      <td>
                        <code>{r.id}</code>
                        {!r.standard && <span class="dezent"> (eigene Regel)</span>}
                      </td>
                      <td>{r.kategorie}</td>
                      <td>
                        <label class="visually-hidden" for={`aktion-${r.id}`}>
                          Aktion für Regel {r.id}
                        </label>
                        <select
                          id={`aktion-${r.id}`}
                          value={r.aktion}
                          disabled={!r.standard}
                          onChange={(e) => {
                            const v = (e.currentTarget as HTMLSelectElement).value;
                            if (istAktion(v)) {
                              setRegel(r.id, { aktion: v });
                            }
                          }}
                        >
                          {AKTIONEN.map((a) => (
                            <option key={a} value={a}>
                              {aktionLabel(a)}
                            </option>
                          ))}
                          {!istAktion(r.aktion) && <option value={r.aktion}>{r.aktion}</option>}
                        </select>
                      </td>
                      <td>{r.beschreibung}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div class="aktionsleiste">
              {!bestaetigen ? (
                <button
                  type="button"
                  class="knopf"
                  disabled={aenderungen.length === 0 || speichert}
                  onClick={() => setBestaetigen(true)}
                >
                  Änderungen speichern …
                </button>
              ) : (
                <div class="bestaetigung" role="group" aria-label="Speichern bestätigen">
                  <p>
                    <strong>{aenderungen.length} Änderung(en) speichern?</strong>
                  </p>
                  <ul class="liste">
                    {aenderungen.map((a, i) => (
                      <li key={i}>{a}</li>
                    ))}
                  </ul>
                  <p class="dezent">
                    Die Änderung wird in <code>policy.json</code> geschrieben und als Audit-Ereignis
                    protokolliert.
                  </p>
                  <button
                    type="button"
                    class="knopf knopf--primaer"
                    disabled={speichert}
                    onClick={speichern}
                  >
                    {speichert ? 'Speichert …' : 'Ja, speichern'}
                  </button>{' '}
                  <button
                    type="button"
                    class="knopf"
                    disabled={speichert}
                    onClick={() => setBestaetigen(false)}
                  >
                    Abbrechen
                  </button>
                </div>
              )}
              {aenderungen.length === 0 && !bestaetigen && (
                <span class="dezent"> Keine ungespeicherten Änderungen.</span>
              )}
            </div>

            {saveFehler !== null && <Fehleranzeige text={saveFehler} />}
            {ergebnis !== null && (
              <p class="hinweis hinweis--frei" role="status">
                Gespeichert. Audit-Ereignis angehängt (
                {formatZeit(ergebnis.auditEreignis.observedAt)}): {ergebnis.auditEreignis.summary}
              </p>
            )}
          </>
        )}
      </div>
    </section>
  );
}
