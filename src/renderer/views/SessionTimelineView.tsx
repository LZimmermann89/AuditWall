/**
 * View 2 — Session-Timeline (voll, LIVE). Menschenlesbare Ereignis-Timeline im
 * Kartenstil mit Filtern nach Ereignistyp und Mindestrisiko.
 * Neue Ereignisse einer laufenden Session werden automatisch angehängt (der
 * Live-Push meldet die gestiegene Ereigniszahl, woraufhin neu eingelesen wird).
 * Riskante Aktionen und Policy-Entscheidungen werden deutlich hervorgehoben.
 */

import type { JSX } from 'preact';
import { useState } from 'preact/hooks';

import type { RiskLevel } from '../../shared/types.js';
import { getApi } from '../api.js';
import { Fehleranzeige, Ladeanzeige, LiveBadge, RisikoBadge } from '../components.js';
import { eventTypLabel, formatZeit } from '../format.js';
import { useIpc } from '../hooks.js';
import { useLiveSessions } from '../live.js';
import { buildHash } from '../router.js';
import { ereignisTypen, filterEvents, istGeblockt, istHervorgehoben } from '../timeline.js';
import { verifyBefund } from '../verify.js';

/** Risiko-Filteroptionen (Mindeststufe). */
const RISIKO_OPTIONEN: ReadonlyArray<{ wert: RiskLevel | ''; label: string }> = [
  { wert: '', label: 'alle Stufen' },
  { wert: 'low', label: 'ab niedrig' },
  { wert: 'medium', label: 'ab mittel' },
  { wert: 'high', label: 'ab hoch' },
  { wert: 'critical', label: 'nur kritisch' },
];

export function SessionTimelineView({ params }: { params: string[] }): JSX.Element {
  const ref = params[0] ?? null;
  const live = useLiveSessions();
  const [typFilter, setTypFilter] = useState<string>('');
  const [risikoFilter, setRisikoFilter] = useState<RiskLevel | ''>('');

  // Live-Metadaten der gewählten Session (steuern das Nachladen bei neuen Events).
  const sessionItem = live.sessions?.find((s) => s.ref === ref) ?? null;
  const vorgaenger =
    live.sessions?.find(
      (s) => s.folderName === sessionItem?.setztFort && s.sessionId === sessionItem.sessionId,
    ) ?? null;
  const eventCount = sessionItem?.eventCount ?? 0;
  const laufend = sessionItem !== null && !sessionItem.finalized;

  // Beim Anstieg der Ereigniszahl (oder Sessionwechsel) neu einlesen — dadurch
  // hängt die Timeline neue Ereignisse einer laufenden Session live an.
  const { loading, error, data } = useIpc(
    () =>
      ref === null ? Promise.resolve({ ok: true as const, data: [] }) : getApi().getEvents(ref),
    [ref, eventCount],
    // Live-Nachladen bei jedem neuen Ereignis: bisherige Timeline sichtbar halten
    // (kein Weg-/Wieder-Aufblitzen, kein „Lädt …"-Screenreader-Spam) — neue
    // Ereignisse ersetzen die alte Liste erst, wenn sie geladen sind.
    { keepPreviousData: true },
  );

  // Integritäts-/Hash-Ketten-Status der Session über den ECHTEN verifySession-
  // Kanal — bei jedem neuen Ereignis (eventCount) erneut nachgerechnet. Eine
  // manipulierte Session wird hier sichtbar als „Hash-Kette ungültig" markiert.
  const verify = useIpc(
    () =>
      ref === null
        ? Promise.resolve({ ok: true as const, data: null })
        : getApi().verifySession(ref),
    [ref, eventCount],
    { keepPreviousData: true },
  );
  const befund = verify.data === null ? null : verifyBefund(verify.data);

  if (ref === null) {
    return (
      <section aria-labelledby="titel-timeline">
        <h2 id="titel-timeline">Session-Timeline</h2>
        <p class="hinweis">Bitte in der Session-Liste eine Session auswählen.</p>
      </section>
    );
  }

  const alleEvents = data ?? [];
  const typen = ereignisTypen(alleEvents);
  const gefiltert = filterEvents(alleEvents, {
    typ: typFilter === '' ? null : typFilter,
    minRisiko: risikoFilter === '' ? null : risikoFilter,
  });

  return (
    <section aria-labelledby="titel-timeline">
      <h2 id="titel-timeline">Session-Timeline</h2>
      <p class="beschreibung">
        Session <code>{sessionItem?.sessionId ?? ref}</code>. Beobachtbare, belegbare Handlungen in
        chronologischer Reihenfolge (redigiert), keine „Gedanken" der KI.
      </p>

      {sessionItem !== null && sessionItem.setztFort !== null && (
        <p class="hinweis">
          Diese Akte setzt eine abgeschlossene Akte derselben Session fort
          {vorgaenger === null ? (
            <>
              : <code>{sessionItem.setztFort}</code> (nicht mehr im Audit-Ordner).
            </>
          ) : (
            <>
              . <a href={buildHash('timeline', vorgaenger.ref)}>Frühere Akte öffnen</a>
            </>
          )}
        </p>
      )}

      <p class="live-status" role="status" aria-live="polite">
        {sessionItem === null ? (
          'Sessionstatus wird geladen …'
        ) : (
          <>
            <LiveBadge finalized={sessionItem.finalized} />{' '}
            {laufend
              ? `${eventCount} Ereignis(se) bisher: neue erscheinen automatisch.`
              : `${eventCount} Ereignis(se), Session abgeschlossen.`}
          </>
        )}
      </p>

      <p class="verify-status" role="status" aria-live="polite" data-testid="verify-status">
        <span class="verify-status__label">Integrität:</span>{' '}
        {befund === null ? (
          <span class="dezent">Hash-Kette wird geprüft …</span>
        ) : (
          <span class={befund.cssKlasse}>{befund.label}</span>
        )}
      </p>
      {befund !== null && befund.begruendungen.length > 0 && (
        <ul class="verify-status__gruende" aria-label="Warum die Hash-Kette ungültig ist">
          {befund.begruendungen.map((grund, i) => (
            <li key={i} class="dezent">
              {grund}
            </li>
          ))}
        </ul>
      )}

      <form class="filterleiste" aria-label="Timeline filtern">
        <label class="filterleiste__feld">
          <span>Ereignistyp</span>
          <select
            value={typFilter}
            onChange={(e) => setTypFilter((e.currentTarget as HTMLSelectElement).value)}
          >
            <option value="">alle Typen</option>
            {typen.map((t) => (
              <option key={t} value={t}>
                {eventTypLabel(t)}
              </option>
            ))}
          </select>
        </label>
        <label class="filterleiste__feld">
          <span>Mindestrisiko</span>
          <select
            value={risikoFilter}
            onChange={(e) =>
              setRisikoFilter((e.currentTarget as HTMLSelectElement).value as RiskLevel | '')
            }
          >
            {RISIKO_OPTIONEN.map((o) => (
              <option key={o.wert} value={o.wert}>
                {o.label}
              </option>
            ))}
          </select>
        </label>
      </form>

      <div>
        {loading && data === null && <Ladeanzeige />}
        {error !== null && <Fehleranzeige text={error} />}
        {data !== null && alleEvents.length === 0 && <p class="hinweis">Keine Ereignisse.</p>}
        {data !== null && alleEvents.length > 0 && gefiltert.length === 0 && (
          <p class="hinweis">Keine Ereignisse für den gewählten Filter.</p>
        )}
        {gefiltert.length > 0 && (
          <ol class="timeline">
            {gefiltert.map((e) => {
              const hervor = istHervorgehoben(e);
              const geblockt = istGeblockt(e);
              const klasse =
                'timeline__eintrag' +
                (hervor ? ' timeline__eintrag--hervor' : '') +
                (geblockt ? ' timeline__eintrag--geblockt' : '');
              return (
                <li key={e.eventId} class={klasse}>
                  <div class="timeline__kopf">
                    <span class="timeline__typ">{eventTypLabel(e.eventType)}</span>
                    <RisikoBadge level={e.riskLevel} />
                    {geblockt && <span class="marke marke--geblockt">nicht ausgeführt</span>}
                    {hervor && !geblockt && <span class="marke marke--achtung">prüfenswert</span>}
                    <time class="dezent">{formatZeit(e.observedAt)}</time>
                  </div>
                  <p class="timeline__summary">{e.summary}</p>
                  {e.actionOutcome !== null && (hervor || geblockt) && (
                    <p class="dezent">Ausgang: {e.actionOutcome}</p>
                  )}
                  {e.riskSignals.length > 0 && (
                    <p class="dezent">Signale: {e.riskSignals.join(', ')}</p>
                  )}
                  <a class="knopf-link" href={buildHash('event', ref, e.eventId)}>
                    Detail
                  </a>
                </li>
              );
            })}
          </ol>
        )}
      </div>
    </section>
  );
}
