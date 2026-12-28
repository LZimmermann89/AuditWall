/**
 * Kleine, wiederverwendbare Preact-Komponenten der App-Shell (deutsche UI).
 */

import type { ComponentChildren, JSX } from 'preact';

import type { RiskLevel } from '../shared/types.js';
import { risikoKlasse, risikoLabel } from './format.js';

/** Ladeanzeige (barrierefrei via aria-live über den Container). */
export function Ladeanzeige(): JSX.Element {
  return <p class="hinweis">Lädt …</p>;
}

/** Fehleranzeige (role=alert für Screenreader). */
export function Fehleranzeige({ text }: { text: string }): JSX.Element {
  return (
    <p class="hinweis hinweis--fehler" role="alert">
      Fehler: {text}
    </p>
  );
}

/** Farbiges Risiko-Badge. */
export function RisikoBadge({ level }: { level: RiskLevel }): JSX.Element {
  return <span class={risikoKlasse(level)}>{risikoLabel(level)}</span>;
}

/**
 * Live-Status-Marke einer Session. Laufende Sessions bekommen einen deutlich
 * sichtbaren „läuft gerade"-Zustand (mehrere gleichzeitig erkennbar); der
 * Text ist und wird von Screenreadern mitgelesen.
 */
export function LiveBadge({ finalized }: { finalized: boolean }): JSX.Element {
  if (finalized) {
    return <span class="livebadge livebadge--fertig">abgeschlossen</span>;
  }
  return (
    <span class="livebadge livebadge--live">
      <span class="livebadge__punkt" aria-hidden="true" />
      läuft gerade
    </span>
  );
}

/** Ein Beschriftung/Wert-Paar (für Beleg-Ansicht und Detailseiten). */
export function Feld({
  label,
  children,
}: {
  label: string;
  children: ComponentChildren;
}): JSX.Element {
  return (
    <div class="feld">
      <dt class="feld__label">{label}</dt>
      <dd class="feld__wert">{children}</dd>
    </div>
  );
}
