/**
 * View 6 — Netzwerk-Selbsttest (voll). Löst den Selbsttest über IPC aus (Logik
 * aus @auditwall/cli, läuft vollständig offline) und zeigt das Ergebnis je
 * Prüfung. Zusätzlich werden die dokumentierten manuellen Prüfwege
 * (OS-Verbindungsmonitor, Offline-Test) dauerhaft angezeigt — jeder kann das
 * Lokalitätsversprechen unabhängig selbst prüfen.
 */

import type { JSX } from 'preact';
import { useState } from 'preact/hooks';

import { getApi } from '../api.js';
import { Fehleranzeige, Ladeanzeige } from '../components.js';
import { formatZeit } from '../format.js';
import { useIpc } from '../hooks.js';
import { selbsttestKlasse, selbsttestLabel } from '../../shared/selbsttest.js';
import type { SelftestRunResult } from '../../shared/types.js';

export function SelftestView(): JSX.Element {
  const info = useIpc(() => getApi().getSelftestInfo(), []);
  const [ergebnis, setErgebnis] = useState<SelftestRunResult | null>(null);
  const [laeuft, setLaeuft] = useState(false);
  const [fehler, setFehler] = useState<string | null>(null);

  const ausfuehren = (): void => {
    setLaeuft(true);
    setFehler(null);
    getApi()
      .runSelftest()
      .then((res) => {
        if (res.ok) {
          setErgebnis(res.data);
        } else {
          setFehler(res.error.message);
        }
      })
      .catch((f: unknown) => setFehler(f instanceof Error ? f.message : String(f)))
      .finally(() => setLaeuft(false));
  };

  return (
    <section aria-labelledby="titel-selftest">
      <h2 id="titel-selftest">Netzwerk-Selbsttest</h2>
      <p class="beschreibung">
        Prüft lokal und offline, ob AuditWall Netzwerkverbindungen nutzt. Die aufgezeichneten
        Agenten prüft der Test nicht.
      </p>

      <p>
        <button type="button" class="knopf" onClick={ausfuehren} disabled={laeuft}>
          {laeuft ? 'Selbsttest läuft …' : 'Selbsttest jetzt ausführen'}
        </button>
      </p>

      <div aria-live="polite">
        {laeuft && <Ladeanzeige />}
        {fehler !== null && <Fehleranzeige text={fehler} />}
        {ergebnis !== null && (
          <>
            <p class={`selftest-gesamt ${selbsttestKlasse(ergebnis.outcome)}`}>
              Gesamtergebnis: {selbsttestLabel(ergebnis.outcome).toUpperCase()}{' '}
              <span class="dezent">({formatZeit(ergebnis.ranAt)})</span>
            </p>
            {ergebnis.checks.map((c) => (
              <article class="pruefung" key={c.id}>
                <h3>
                  {c.titel}{' '}
                  <span class={selbsttestKlasse(c.status)}>({selbsttestLabel(c.status)})</span>
                </h3>
                <ul class="liste">
                  {c.details.map((d, i) => (
                    <li key={i}>{d}</li>
                  ))}
                </ul>
              </article>
            ))}
          </>
        )}
      </div>

      <h3>Manuelle Prüfwege (unabhängig vom Selbsttest)</h3>
      <div aria-live="polite">
        {info.loading && <Ladeanzeige />}
        {info.error !== null && <Fehleranzeige text={info.error} />}
        {info.data !== null && (
          <>
            <p class="beschreibung">{info.data.hinweis}</p>
            {info.data.checks.map((c) => (
              <article class="pruefung" key={c.titel}>
                <h4>
                  {c.titel} <span class="dezent">({c.status})</span>
                </h4>
                <ul class="liste">
                  {c.details.map((d, i) => (
                    <li key={i}>{d}</li>
                  ))}
                </ul>
              </article>
            ))}
          </>
        )}
      </div>
    </section>
  );
}
