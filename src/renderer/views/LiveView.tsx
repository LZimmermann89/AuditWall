/**
 * View „Live" — Live-Monitor der laufenden Claude-Code-Sessions.
 *
 * Zeigt die aktuell (best-effort) erkannten laufenden Sessions mit Projekt und
 * Aufzeichnungs-Status, live über den Push-Kanal aktualisiert. Die Erkennung ist
 * als best-effort-Heuristik gekennzeichnet (kann Sessions übersehen oder
 * Fremdprozesse anzeigen).
 *
 * Barrierefrei: semantische Tabelle, Status als Wort (nicht nur Farbe), schmale
 * aria-live-Ansage der Zahl (nicht die ganze dynamische Tabelle), sichtbarer Fokus.
 */

import type { JSX } from 'preact';

import {
  AUFZEICHNUNG_TEXTE,
  laufendeAriaLabel,
  laufendeStatusText,
  laufendeZusammenfassung,
} from '../agentprojekte.js';
import { Fehleranzeige, Ladeanzeige } from '../components.js';
import { useRunningSessions } from '../liveagenten.js';

export function LiveView(): JSX.Element {
  const { loading, error, sessions } = useRunningSessions();

  return (
    <section aria-labelledby="titel-live">
      <h2 id="titel-live">Live-Monitor</h2>
      <p class="beschreibung">{AUFZEICHNUNG_TEXTE.liveEinleitung}</p>

      {/* Nur die knappe Zahl wird angesagt — nicht die ganze, sich laufend
          ändernde Tabelle (sonst Screenreader-Flut bei mehreren Sessions). */}
      <p class="live-status" role="status" aria-live="polite">
        {sessions === null ? '' : laufendeZusammenfassung(sessions)}
      </p>

      <div aria-live="polite">
        {loading && sessions === null && <Ladeanzeige />}
        {error !== null && <Fehleranzeige text={error} />}
        {sessions !== null && sessions.length === 0 && (
          <p class="hinweis">
            Aktuell wird keine laufende Claude-Code-Session erkannt. Das kann bedeuten, dass keine
            läuft, oder dass die Heuristik sie (noch) nicht sieht.
          </p>
        )}
      </div>

      {sessions !== null && sessions.length > 0 && (
        <div class="tabelle-scroll">
          <table>
            <thead>
              <tr>
                <th scope="col">Status</th>
                <th scope="col">Projekt</th>
                <th scope="col">Aufzeichnung</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.pid} aria-label={laufendeAriaLabel(s)}>
                  <td>
                    <span class="livebadge livebadge--live">
                      <span class="livebadge__punkt" aria-hidden="true" />
                      läuft gerade
                    </span>
                  </td>
                  <td class="projektkarte__name">{s.projectName}</td>
                  <td>
                    <span class={s.recording ? 'status--ok' : 'status--fehler'}>
                      {laufendeStatusText(s)}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
