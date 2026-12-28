/**
 * View 5 — Beleg-Ansicht (ECHT funktionsfähig). Die wichtigste
 * Vertrauensseite: zeigt alle Felder aus dem Main-Prozess.
 */

import type { JSX } from 'preact';

import { getApi } from '../api.js';
import { hashKetteText, letzterSelbsttestText } from '../beleg.js';
import { Feld, Fehleranzeige, Ladeanzeige } from '../components.js';
import { formatZeit, jaNein, statusKlasse } from '../format.js';
import { useIpc } from '../hooks.js';

export function BelegView(): JSX.Element {
  const { loading, error, data } = useIpc(() => getApi().getBelegInfo(), []);

  return (
    <section aria-labelledby="titel-beleg">
      <h2 id="titel-beleg">Beleg-Ansicht</h2>
      <p class="beschreibung">
        Angaben über AuditWall selbst. Der SBOM-Hash stammt aus der beim Build erzeugten
        CycloneDX-SBOM. Den Build-Hash enthalten nur Release-Builds.
      </p>

      <div aria-live="polite">
        {loading && <Ladeanzeige />}
        {error !== null && <Fehleranzeige text={error} />}
        {data !== null && (
          <>
            <dl class="feldliste">
              <Feld label="Produktversion">{data.produktVersion}</Feld>
              <Feld label="Build-Hash">
                {data.buildHash ?? 'nicht hinterlegt (kein Release-Build)'}
              </Feld>
              <Feld label="SBOM-Hash">{data.sbomHash ?? 'nicht gefunden'}</Feld>
              <Feld label="Installationspfad">
                <code>{data.installationspfad}</code>
              </Feld>
              <Feld label="Audit-Datenpfad">
                <code>{data.auditDatenpfad}</code>
              </Feld>
              <Feld label="Aktive Adapter">
                <ul class="liste">
                  {data.aktiveAdapter.map((a) => (
                    <li key={a.name}>
                      {a.name}: {a.status}
                      <br />
                      <span class="dezent">Erfassungsgrad: {a.erfassungsgrad}</span>
                    </li>
                  ))}
                </ul>
              </Feld>
              <Feld label="Hook-Konfiguration">
                <ul class="liste">
                  {data.hooks.map((h) => (
                    <li key={h.scope}>
                      {h.scope}:{' '}
                      {h.installiert
                        ? `installiert (${h.ereignisse} Ereignisse)`
                        : 'nicht installiert'}
                      {h.hookConfigHash !== null && (
                        <>
                          {' '}
                          <span class="dezent">Hash: {h.hookConfigHash}</span>
                        </>
                      )}
                    </li>
                  ))}
                </ul>
              </Feld>
              <Feld label="Port-Status">
                <span class={statusKlasse(!data.portOffen)}>{data.portHinweis}</span>
              </Feld>
              <Feld label="Netzwerkzugriffe von AuditWall">
                <span class={statusKlasse(!data.netzwerkzugriffeBeobachtet)}>
                  {data.netzwerkHinweis}
                </span>
              </Feld>
              <Feld label="Letzter Netzwerk-Selbsttest">
                {letzterSelbsttestText(data, formatZeit)}
              </Feld>
              <Feld label="Redaktionsmodus">{data.redaktionsmodusLabel}</Feld>
              <Feld label="Hash-Ketten-Status">{hashKetteText(data)}</Feld>
              <Feld label="Signaturstatus">
                {data.signaturstatus}
                {data.fingerprint !== null && (
                  <>
                    <br />
                    <span class="dezent">Fingerprint: {data.fingerprint}</span>
                  </>
                )}
              </Feld>
              <Feld label="Export-Status">
                {data.exportStatus.packs} exportierte(s) Audit-Pack(s) vorhanden
              </Feld>
            </dl>

            <p class="hinweis" role="note">
              {data.agentCloudHinweis}
            </p>
            <p class="hinweis hinweis--frei" role="note">
              {data.freeForeverHinweis}
            </p>
            <p class="dezent">Kein Port offen: {jaNein(!data.portOffen)}.</p>
          </>
        )}
      </div>
    </section>
  );
}
