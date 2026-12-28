/**
 * Auto-Popup „Neue Claude-Code-Session erkannt".
 *
 * Erscheint, wenn eine NEUE laufende Session in einem Projekt auftaucht, dessen
 * Aufzeichnung AUS ist (Auslöse-Logik rein in {@link ./agentprojekte.ts}). Bietet
 * drei Wege an: dieses Projekt aufzeichnen / nicht jetzt / nie für dieses Projekt.
 *
 * Barrierefrei (WCAG 2.2 AA): modaler Dialog (`role="dialog"`, `aria-modal`),
 * Fokusfang innerhalb des Dialogs, Fokus-Rückgabe an das zuvor fokussierte
 * Element beim Schließen, Escape schließt (= „nicht jetzt"), sichtbarer Fokus
 * (globales CSS). Keine Remote-Ressource — alles über die gesandboxte Brücke.
 */

import type { JSX } from 'preact';
import { useCallback, useEffect, useRef } from 'preact/hooks';

import { AUFZEICHNUNG_TEXTE, popupFrage, type PopupKandidat } from './agentprojekte.js';

/** Eigenschaften des Session-Popups. */
export interface SessionPopupProps {
  /** Projekt, für das die Aufzeichnung angeboten wird. */
  kandidat: PopupKandidat;
  /** „Ja, dieses Projekt aufzeichnen". */
  onAufzeichnen: () => void;
  /** „Nicht jetzt" (auch Escape/Overlay-Klick/X). */
  onNichtJetzt: () => void;
  /** „Nie für dieses Projekt". */
  onNie: () => void;
  /** true, solange die Aufzeichnungs-Aktion läuft (Knöpfe gesperrt). */
  beschaeftigt?: boolean;
  /** Warum sich die Aufzeichnung nicht einschalten ließ. */
  fehler?: string | null;
}

/** Titel-Element-ID (verknüpft Dialog und Überschrift via aria-labelledby). */
const TITEL_ID = 'session-popup-titel';
/** Beschreibungs-Element-ID (aria-describedby). */
const BESCHREIBUNG_ID = 'session-popup-frage';

/** CSS-Selektor für fokussierbare Elemente (für den Fokusfang). */
const FOKUSSIERBAR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function SessionPopup(props: SessionPopupProps): JSX.Element {
  const {
    kandidat,
    onAufzeichnen,
    onNichtJetzt,
    onNie,
    beschaeftigt = false,
    fehler = null,
  } = props;
  const dialogRef = useRef<HTMLDivElement>(null);
  // Element, das vor dem Popup fokussiert war — bekommt beim Schließen den Fokus
  // zurück (ARIA-APG-Dialog-Muster), damit ein Tastaturnutzer nicht im <body> landet.
  const vorherigerFokusRef = useRef<HTMLElement | null>(null);

  // Beim Öffnen: auslösendes Element merken und Fokus in den Dialog ziehen; beim
  // Schließen (Cleanup) den Fokus zurückgeben.
  useEffect(() => {
    const aktivVorher = document.activeElement;
    vorherigerFokusRef.current = aktivVorher instanceof HTMLElement ? aktivVorher : null;
    dialogRef.current?.focus();
    return () => {
      vorherigerFokusRef.current?.focus();
      vorherigerFokusRef.current = null;
    };
  }, []);

  // Escape schließt (= „nicht jetzt"), Tab bleibt im Dialog gefangen.
  const onKeyDown = useCallback(
    (e: JSX.TargetedKeyboardEvent<HTMLDivElement>): void => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onNichtJetzt();
        return;
      }
      if (e.key !== 'Tab' || dialogRef.current === null) {
        return;
      }
      const fokusierbare = Array.from(
        dialogRef.current.querySelectorAll<HTMLElement>(FOKUSSIERBAR),
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);
      if (fokusierbare.length === 0) {
        return;
      }
      const erstes = fokusierbare[0]!;
      const letztes = fokusierbare[fokusierbare.length - 1]!;
      const aktiv = document.activeElement;
      // Liegt der Fokus noch auf dem Dialog-Container (tabindex=-1, direkt nach dem
      // Öffnen), fängt der Container den Tab ab, damit Shift+Tab nicht rückwärts in
      // den Hintergrund springt.
      if (aktiv === dialogRef.current) {
        e.preventDefault();
        (e.shiftKey ? letztes : erstes).focus();
        return;
      }
      if (e.shiftKey && aktiv === erstes) {
        e.preventDefault();
        letztes.focus();
      } else if (!e.shiftKey && aktiv === letztes) {
        e.preventDefault();
        erstes.focus();
      }
    },
    [onNichtJetzt],
  );

  return (
    <div class="popup-overlay" onClick={onNichtJetzt}>
      <div
        class="popup"
        role="dialog"
        aria-modal="true"
        aria-labelledby={TITEL_ID}
        aria-describedby={BESCHREIBUNG_ID}
        tabindex={-1}
        ref={dialogRef}
        onKeyDown={onKeyDown}
        onClick={(e) => e.stopPropagation()}
      >
        <div class="popup__kopf">
          <h2 id={TITEL_ID} class="popup__titel">
            {AUFZEICHNUNG_TEXTE.popupTitel}
          </h2>
          <button
            type="button"
            class="popup__schliessen"
            onClick={onNichtJetzt}
            aria-label="Schließen (nicht jetzt aufzeichnen)"
          >
            ✕
          </button>
        </div>

        <p id={BESCHREIBUNG_ID} class="popup__frage">
          {popupFrage(kandidat.projectName)}
        </p>

        {fehler !== null && (
          <p class="hinweis hinweis--fehler" role="alert">
            {fehler}
          </p>
        )}

        <div class="popup__aktionen">
          <button
            type="button"
            class="knopf knopf--primaer"
            onClick={onAufzeichnen}
            disabled={beschaeftigt}
          >
            {beschaeftigt ? 'einen Moment …' : AUFZEICHNUNG_TEXTE.popupJa}
          </button>
          <button type="button" class="knopf" onClick={onNichtJetzt} disabled={beschaeftigt}>
            {AUFZEICHNUNG_TEXTE.popupNichtJetzt}
          </button>
          <button type="button" class="knopf" onClick={onNie} disabled={beschaeftigt}>
            {AUFZEICHNUNG_TEXTE.popupNie}
          </button>
        </div>
      </div>
    </div>
  );
}
