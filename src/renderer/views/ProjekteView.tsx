/**
 * View „Projekte" — Projekt-Picker.
 *
 * Listet die aufzeichenbaren Projekte (getRecordableProjects) mit je einem klaren
 * Aufzeichnungs-Schalter (setProjectRecording) und einer ehrlichen, korrekt-offen
 * formulierten Kurz-Erklärung. Enthält außerdem den Schalter „Log-Ordner bei
 * Sitzungsende automatisch öffnen" (Aufgabe 4, Default an).
 *
 * Barrierefrei: semantische Liste, echte Checkbox-Schalter (Tastatur), Status als
 * Wort (nicht nur Farbe), sichtbarer Fokus, schmale aria-live-Ansagen.
 */

import type { JSX } from 'preact';

import {
  AUFZEICHNUNG_TEXTE,
  projektSchalterAria,
  projektStatusText,
  sortiereProjekte,
  zaehleAufgezeichnet,
} from '../agentprojekte.js';
import { Fehleranzeige, Ladeanzeige } from '../components.js';
import { useAppSettings, useRecordableProjects } from '../liveagenten.js';

export function ProjekteView(): JSX.Element {
  const { loading, error, projects, busyPfad, setzeAufzeichnung } = useRecordableProjects();
  const settings = useAppSettings();
  const liste = projects === null ? [] : sortiereProjekte(projects);
  const aufgezeichnet = projects === null ? 0 : zaehleAufgezeichnet(projects);

  return (
    <section aria-labelledby="titel-projekte">
      <h2 id="titel-projekte">Projekte</h2>
      <p class="beschreibung">{AUFZEICHNUNG_TEXTE.pickerEinleitung}</p>

      {/* Ehrliche Kurz-Erklärung der Aufzeichnungs-Grenze (korrekt-offen). */}
      <p class="hinweis">{AUFZEICHNUNG_TEXTE.aktivierenErklaerung}</p>

      <p class="live-status" role="status" aria-live="polite">
        {projects === null
          ? ''
          : aufgezeichnet === 0
            ? 'Kein Projekt wird aufgezeichnet.'
            : aufgezeichnet === 1
              ? '1 Projekt wird aufgezeichnet.'
              : `${aufgezeichnet} Projekte werden aufgezeichnet.`}
      </p>

      <div aria-live="polite">
        {loading && projects === null && <Ladeanzeige />}
        {error !== null && <Fehleranzeige text={error} />}
        {projects !== null && projects.length === 0 && (
          <p class="hinweis">
            Kein Projekt gefunden. Sobald du in einem Projekt mit Claude Code arbeitest oder es
            bereits Audit-Daten gibt, erscheint es hier.
          </p>
        )}
      </div>

      {liste.length > 0 && (
        <ul class="projektliste" aria-label="Aufzeichenbare Projekte">
          {liste.map((p) => {
            const beschaeftigt = busyPfad === p.projectPath;
            return (
              <li key={p.projectPath} class="projektkarte">
                <div class="projektkarte__kopf">
                  <span class="projektkarte__name">{p.projectName}</span>
                  {p.running && (
                    <span class="livebadge livebadge--live">
                      <span class="livebadge__punkt" aria-hidden="true" />
                      läuft gerade
                    </span>
                  )}
                </div>
                <p class="projektkarte__status">
                  <span class={p.recording ? 'status--ok' : 'dezent'}>{projektStatusText(p)}</span>
                </p>
                <label class="schalter schalter--zeile">
                  <input
                    type="checkbox"
                    checked={p.recording}
                    disabled={beschaeftigt}
                    aria-label={projektSchalterAria(p)}
                    onChange={(e) =>
                      setzeAufzeichnung(p.projectPath, (e.target as HTMLInputElement).checked)
                    }
                  />
                  <span>
                    {p.recording ? 'Aufzeichnung aktiv' : 'aufzeichnen'}
                    {beschaeftigt ? ': einen Moment …' : ''}
                  </span>
                </label>
              </li>
            );
          })}
        </ul>
      )}

      {/* Aufgabe 4: Schalter „Log-Ordner bei Sitzungsende automatisch öffnen". */}
      <section class="einstellung" aria-labelledby="titel-autoopen">
        <h3 id="titel-autoopen">Log-Ordner automatisch öffnen</h3>
        <p class="dezent">{AUFZEICHNUNG_TEXTE.autoOpenErklaerung}</p>
        {settings.error !== null && <Fehleranzeige text={settings.error} />}
        <label class="schalter schalter--zeile">
          <input
            type="checkbox"
            checked={settings.settings?.autoOpenLogFolderOnFinalize ?? true}
            disabled={settings.loading || settings.busy || settings.settings === null}
            aria-label={AUFZEICHNUNG_TEXTE.autoOpenSchalter}
            onChange={(e) => settings.setzeAutoOpen((e.target as HTMLInputElement).checked)}
          />
          <span>
            {AUFZEICHNUNG_TEXTE.autoOpenSchalter}
            {settings.busy ? ': einen Moment …' : ''}
          </span>
        </label>
      </section>
    </section>
  );
}
