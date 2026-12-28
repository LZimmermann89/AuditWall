/**
 * View 1 — Session-Liste (voll, LIVE). Zeigt alle Sessions nach Workspace
 * gruppiert und nach Aktualität sortiert. Mehrere gleichzeitig laufende Sessions
 * sind über eine „läuft gerade"-Marke nebeneinander erkennbar; neue Sessions und
 * neue Ereignisse erscheinen automatisch über den Live-Push-Kanal (ohne Neuladen).
 */

import type { JSX } from 'preact';

import { Fehleranzeige, Ladeanzeige, LiveBadge, RisikoBadge } from '../components.js';
import { statusKlasse, formatZeit } from '../format.js';
import { useLiveSessions } from '../live.js';
import { buildHash } from '../router.js';
import { gruppiereSessions, sessionAriaLabel, zaehleLaufende } from '../sessions.js';
import { sessionHashKettenAria } from '../verify.js';

export function SessionListView(): JSX.Element {
  const { loading, error, sessions } = useLiveSessions();
  const gruppen = sessions === null ? [] : gruppiereSessions(sessions);
  const laufend = sessions === null ? 0 : zaehleLaufende(sessions);
  const unlesbar = sessions === null ? 0 : sessions.filter((s) => !s.manifestOk).length;

  return (
    <section aria-labelledby="titel-sessions">
      <h2 id="titel-sessions">Session-Liste</h2>
      <p class="beschreibung">
        Alle lokal aufgezeichneten Audit-Sessions, nach Workspace gruppiert und live aktualisiert.
        Die Hash-Kette wird beim Einlesen nachgerechnet.
      </p>

      <p class="live-status" role="status" aria-live="polite">
        {laufend === 0
          ? 'Aktuell läuft keine Session.'
          : laufend === 1
            ? '1 Session läuft gerade.'
            : `${laufend} Sessions laufen gerade.`}
      </p>

      {/* Nur die schmalen Zustandshinweise werden angesagt — NICHT die ganze
          dynamische Tabelle (die sich bei vielen parallelen Sessions laufend
          ändert und sonst eine Screenreader-Flut auslöst). */}
      <div aria-live="polite">
        {loading && sessions === null && <Ladeanzeige />}
        {error !== null && <Fehleranzeige text={error} />}
        {sessions !== null && sessions.length === 0 && (
          <p class="hinweis">Keine Sessions gefunden. Zeichne zuerst eine Session auf.</p>
        )}
      </div>

      <div>
        {gruppen.map((gruppe) => (
          <section
            key={gruppe.workspace}
            class="ws-gruppe"
            aria-label={`Workspace ${gruppe.workspace}`}
          >
            <h3 class="ws-gruppe__titel">
              <span class="ws-gruppe__name">{gruppe.workspace}</span>
              <span class="dezent">
                {gruppe.sessions.length} Session(s)
                {gruppe.laufend > 0 ? ` · ${gruppe.laufend} laufend` : ''}
              </span>
            </h3>
            <div class="tabelle-scroll">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Status</th>
                    <th scope="col">Agent</th>
                    <th scope="col">Startzeit</th>
                    <th scope="col">Events</th>
                    <th scope="col">Risiko</th>
                    <th scope="col">Hash-Kette</th>
                    <th scope="col">Aktion</th>
                  </tr>
                </thead>
                <tbody>
                  {gruppe.sessions.map((s) => (
                    <tr key={s.ref} class={s.finalized ? undefined : 'zeile--live'}>
                      <td>
                        <LiveBadge finalized={s.finalized} />
                      </td>
                      <td>
                        {s.agentName}
                        <br />
                        <span class="dezent">{s.agentModel}</span>
                      </td>
                      <td>
                        <time class="dezent">{formatZeit(s.startedAt)}</time>
                        {s.setztFort !== null && (
                          <>
                            <br />
                            <span class="dezent">Fortsetzung einer früheren Akte</span>
                          </>
                        )}
                      </td>
                      <td class="zahl">{s.eventCount}</td>
                      <td>
                        <RisikoBadge level={s.maxRiskLevel} />
                      </td>
                      <td>
                        {s.manifestOk ? (
                          <span
                            class={statusKlasse(s.chainValid)}
                            aria-label={sessionHashKettenAria(s)}
                          >
                            {s.chainValid ? 'gültig' : 'ungültig'}
                          </span>
                        ) : (
                          <span class="status status--fehler">Manifest unlesbar</span>
                        )}
                      </td>
                      <td>
                        <a
                          class="knopf-link"
                          href={buildHash('timeline', s.ref)}
                          aria-label={`Timeline öffnen: ${sessionAriaLabel(s)}`}
                        >
                          Timeline
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        ))}

        {unlesbar > 0 && (
          <p class="hinweis hinweis--fehler">
            {unlesbar} Session(s) mit unlesbarem Manifest werden mit Hinweis angezeigt.
          </p>
        )}
      </div>
    </section>
  );
}
