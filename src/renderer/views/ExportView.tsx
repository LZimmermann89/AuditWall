/**
 * View 8 — Export-Center (voll). Löst Audit-Pack-, Management-Report- und
 * Readiness-Export über IPC aus (@auditwall/export-pack). Zeigt den aktiven
 * Redaktionsmodus und verlangt für den Rohdaten-Export (Audit-Pack, --raw)
 * einen ausdrücklichen Bestätigungsdialog. Nach dem Export werden der
 * (relative, redigierte) Ablageort und — beim Audit-Pack — der Signatur-
 * Fingerprint angezeigt (kein absoluter Pfad-Leak).
 */

import type { JSX } from 'preact';
import { useState } from 'preact/hooks';

import type { ExportRequest, ExportResult } from '../../shared/types.js';
import { getApi } from '../api.js';
import { Fehleranzeige, Ladeanzeige } from '../components.js';
import { exportArtBeschreibung, exportArtLabel, exportErgebnisText } from '../exporte.js';
import { useIpc } from '../hooks.js';
import { useLiveSessions } from '../live.js';

export function ExportView(): JSX.Element {
  const beleg = useIpc(() => getApi().getBelegInfo(), []);
  const live = useLiveSessions();
  const [ref, setRef] = useState<string>('');
  const [includeRaw, setIncludeRaw] = useState(false);
  const [rawDialog, setRawDialog] = useState(false);
  const [laeuft, setLaeuft] = useState(false);
  const [fehler, setFehler] = useState<string | null>(null);
  const [ergebnis, setErgebnis] = useState<ExportResult | null>(null);

  const sessions = live.sessions ?? [];
  const gewaehlt = ref !== '' ? ref : (sessions[0]?.ref ?? '');

  const ausfuehren = (request: ExportRequest): void => {
    setLaeuft(true);
    setFehler(null);
    setErgebnis(null);
    getApi()
      .runExport(request)
      .then((res) => {
        if (res.ok) {
          setErgebnis(res.data);
        } else {
          setFehler(res.error.message);
        }
      })
      .catch((f: unknown) => setFehler(f instanceof Error ? f.message : String(f)))
      .finally(() => {
        setLaeuft(false);
        setRawDialog(false);
      });
  };

  const exportPack = (bestaetigt: boolean): void => {
    if (gewaehlt === '') {
      return;
    }
    if (includeRaw && !bestaetigt) {
      setRawDialog(true);
      return;
    }
    ausfuehren({
      kind: 'audit-pack',
      ref: gewaehlt,
      includeRaw,
      confirmRaw: includeRaw ? bestaetigt : false,
    });
  };

  return (
    <section aria-labelledby="titel-export">
      <h2 id="titel-export">Export-Center</h2>
      <p class="beschreibung">
        Erzeugt Beweispakete und Reports lokal: keine Datenübertragung. Alle Ablageorte werden
        relativ zum Audit-Ordner angezeigt.
      </p>

      <div aria-live="polite">
        {beleg.loading && <Ladeanzeige />}
        {beleg.error !== null && <Fehleranzeige text={beleg.error} />}
        {beleg.data !== null && (
          <p class="hinweis" role="note">
            Aktiver Redaktionsmodus: <strong>{beleg.data.redaktionsmodusLabel}</strong>. Bereits{' '}
            {beleg.data.exportStatus.packs} Audit-Pack(s) vorhanden.
          </p>
        )}
      </div>

      <fieldset class="exportfeld">
        <legend>Session wählen</legend>
        <label class="filterleiste__feld">
          <span>Session</span>
          <select
            value={gewaehlt}
            onChange={(e) => setRef((e.currentTarget as HTMLSelectElement).value)}
          >
            {sessions.length === 0 && <option value="">keine Session vorhanden</option>}
            {sessions.map((s) => (
              <option key={s.ref} value={s.ref}>
                {s.workspace} · {s.agentName} · {s.startedAt.slice(0, 19).replace('T', ' ')}
              </option>
            ))}
          </select>
        </label>
      </fieldset>

      <fieldset class="exportfeld">
        <legend>{exportArtLabel('audit-pack')}</legend>
        <p class="dezent">{exportArtBeschreibung('audit-pack')}</p>
        <label class="schalter schalter--zeile">
          <input
            type="checkbox"
            checked={includeRaw}
            onChange={(e) => setIncludeRaw((e.currentTarget as HTMLInputElement).checked)}
          />{' '}
          Rohdaten-Tresor einschließen (Vollbeleg, --raw)
        </label>
        <p>
          <button
            type="button"
            class="knopf knopf--primaer"
            disabled={laeuft || gewaehlt === ''}
            onClick={() => exportPack(false)}
          >
            Audit-Pack exportieren
          </button>
        </p>
        {rawDialog && (
          <div
            class="bestaetigung bestaetigung--warnung"
            role="alertdialog"
            aria-label="Rohdaten-Export bestätigen"
          >
            <p>
              <strong>Rohdaten-Export bestätigen.</strong> Das Pack enthält dann den verschlüsselten
              Rohdaten-Tresor. Die verschlüsselten Blobs verlassen damit das Gerät (Offline-Brute-
              Force-Risiko gegen die lokale Passphrase). Nur an vertrauenswürdige Empfänger geben.
            </p>
            <button
              type="button"
              class="knopf knopf--gefahr"
              disabled={laeuft}
              onClick={() => exportPack(true)}
            >
              Ja, mit Rohdaten exportieren
            </button>{' '}
            <button
              type="button"
              class="knopf"
              disabled={laeuft}
              onClick={() => setRawDialog(false)}
            >
              Abbrechen
            </button>
          </div>
        )}
      </fieldset>

      <fieldset class="exportfeld">
        <legend>{exportArtLabel('management-report')}</legend>
        <p class="dezent">{exportArtBeschreibung('management-report')}</p>
        <button
          type="button"
          class="knopf"
          disabled={laeuft || gewaehlt === ''}
          onClick={() => ausfuehren({ kind: 'management-report', ref: gewaehlt })}
        >
          Management-Report exportieren
        </button>
      </fieldset>

      <fieldset class="exportfeld">
        <legend>{exportArtLabel('readiness')}</legend>
        <p class="dezent">{exportArtBeschreibung('readiness')}</p>
        <button
          type="button"
          class="knopf"
          disabled={laeuft}
          onClick={() => ausfuehren({ kind: 'readiness', workspace: null })}
        >
          Readiness-Report exportieren (alle Workspaces)
        </button>
      </fieldset>

      <div aria-live="polite">
        {laeuft && <Ladeanzeige />}
        {fehler !== null && <Fehleranzeige text={fehler} />}
        {ergebnis !== null && (
          <div class="hinweis hinweis--frei" role="status">
            <p>
              <strong>{exportArtLabel(ergebnis.kind)} erstellt.</strong>{' '}
              {exportErgebnisText(ergebnis)}
            </p>
            <ul class="liste">
              {ergebnis.artifacts.map((a) => (
                <li key={a.relPath}>
                  {a.name}: <code>{a.relPath}</code>
                </li>
              ))}
            </ul>
            {ergebnis.fingerprint !== null && (
              <p class="dezent">
                Signatur-Fingerprint (über einen zweiten Kanal abgleichen):{' '}
                <code>{ergebnis.fingerprint}</code>
              </p>
            )}
            <p class="dezent">{ergebnis.hinweis}</p>
          </div>
        )}
      </div>
    </section>
  );
}
