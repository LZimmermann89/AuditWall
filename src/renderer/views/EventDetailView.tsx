/**
 * View 3 — Event-Detail (voll). Zeigt zu einem Ereignis: redigierte Tool-Ein-/
 * Ausgabe, die Erklärung samt Belegquellen (explanation.basis), Risiko und
 * Signale im Klartext, den Hash-Status (Integritätsanker) und — falls vorhanden
 * — einen Verweis auf den zugehörigen Datei-Diff. Es werden ausschließlich
 * beobachtbare, belegbare Handlungen gezeigt (keine „Gedanken" der KI).
 */

import type { JSX } from 'preact';

import { getApi } from '../api.js';
import { Feld, Fehleranzeige, Ladeanzeige, RisikoBadge } from '../components.js';
import { dateiAenderungenText, dateiZeile } from '../dateiaenderungen.js';
import { eventTypLabel, formatZeit } from '../format.js';
import { useIpc } from '../hooks.js';
import { buildHash } from '../router.js';

export function EventDetailView({ params }: { params: string[] }): JSX.Element {
  const ref = params[0] ?? null;
  const eventId = params[1] ?? null;
  const { loading, error, data } = useIpc(
    () =>
      ref === null ? Promise.resolve({ ok: true as const, data: [] }) : getApi().getEvents(ref),
    [ref],
  );

  if (ref === null || eventId === null) {
    return (
      <section aria-labelledby="titel-event">
        <h2 id="titel-event">Event-Detail</h2>
        <p class="hinweis">Bitte in der Timeline ein Ereignis auswählen.</p>
      </section>
    );
  }

  const event = data?.find((e) => e.eventId === eventId) ?? null;

  return (
    <section aria-labelledby="titel-event">
      <h2 id="titel-event">Event-Detail</h2>
      <p class="beschreibung">
        Beobachtbare, belegbare Handlung (redigiert) aus Session <code>{ref}</code>.
      </p>
      <div aria-live="polite">
        {loading && <Ladeanzeige />}
        {error !== null && <Fehleranzeige text={error} />}
        {data !== null && event === null && (
          <p class="hinweis">Ereignis {eventId} nicht gefunden.</p>
        )}
        {event !== null && (
          <>
            <p class="beschreibung">
              <RisikoBadge level={event.riskLevel} /> {formatZeit(event.observedAt)}{' '}
              <code>{eventTypLabel(event.eventType)}</code>
            </p>

            <dl class="feldliste">
              <Feld label="Ereignis-ID">
                <code>{event.eventId}</code>
              </Feld>
              {event.toolName !== null && <Feld label="Werkzeug">{event.toolName}</Feld>}
              <Feld label="Erklärung">{event.summary}</Feld>
              {event.actionOutcome !== null && (
                <Feld label="Ausgang der Aktion">{event.actionOutcome}</Feld>
              )}
              <Feld label="Belegquellen (Basis)">
                {event.basis.length === 0 ? (
                  <span class="dezent">keine</span>
                ) : (
                  <ul class="liste">
                    {event.basis.map((b, i) => (
                      <li key={i}>
                        <code>{b}</code>
                      </li>
                    ))}
                  </ul>
                )}
                <p class="dezent">Die Erklärung stützt sich nur auf diese Angaben.</p>
              </Feld>
              <Feld label="Risiko">
                <RisikoBadge level={event.riskLevel} />{' '}
                <span class="dezent">Score {event.riskScore}</span>
              </Feld>
              <Feld label="Signale">
                {event.riskSignals.length === 0 ? (
                  <span class="dezent">keine</span>
                ) : (
                  <ul class="liste">
                    {event.riskSignals.map((s, i) => (
                      <li key={i}>{s}</li>
                    ))}
                  </ul>
                )}
              </Feld>
              <Feld label="Hash-Status">
                {event.eventHash === null ? (
                  <span class="dezent">kein Integritätsanker vorhanden</span>
                ) : (
                  <>
                    <code class="hash">{event.eventHash}</code>
                    <p class="dezent">
                      Ereignis-Hash aus der Kette. Die ganze Kette rechnet die Integritätsprüfung
                      der Session nach.
                    </p>
                  </>
                )}
              </Feld>
              {event.fileChanges !== null && (
                <Feld label="Dateien">
                  {dateiAenderungenText(event.fileChanges)}
                  {event.fileChanges.files.length > 0 && (
                    <ul class="liste">
                      {event.fileChanges.files.map((datei) => (
                        <li key={datei.path}>{dateiZeile(datei)}</li>
                      ))}
                    </ul>
                  )}
                </Feld>
              )}
              <Feld label="Zugehöriger Diff">
                {event.diffRef === null ? (
                  <span class="dezent">kein Datei-Diff zu diesem Ereignis</span>
                ) : (
                  <a class="knopf-link" href={buildHash('diff', ref, event.diffRef)}>
                    Diff öffnen
                  </a>
                )}
              </Feld>
            </dl>

            {event.toolInput !== null && (
              <details open>
                <summary>Redigierte Tool-Eingabe</summary>
                <pre class="code-block">{event.toolInput}</pre>
              </details>
            )}
            {event.toolOutput !== null && (
              <details>
                <summary>Redigierte Tool-Antwort</summary>
                <pre class="code-block">{event.toolOutput}</pre>
              </details>
            )}
            {event.reasoning !== null && (
              <details>
                <summary>Vom Agenten ausgegebenes Reasoning (Modell-Ausgabe, redigiert)</summary>
                <p class="dezent">
                  Diesen Text hat der Agent ausgegeben. Er ist kein internes Denkprotokoll und kann
                  zusammengefasst oder unvollständig sein. Manche Modelle geben gar keinen aus. Vor
                  dem Speichern wurde er redigiert.
                </p>
                <pre class="code-block">{event.reasoning}</pre>
              </details>
            )}
            <details>
              <summary>Vollständiges, redigiertes Roh-Event (JSON)</summary>
              <pre class="code-block">{event.json}</pre>
            </details>
          </>
        )}
      </div>
    </section>
  );
}
