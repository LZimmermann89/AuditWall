/**
 * Onboarding-Wizard — mehrstufiger Einrichtungs-Dialog (Preact).
 *
 * Erscheint beim ersten Start automatisch (Kriterium in {@link ./wizard.ts}:
 * kein Adapter installiert UND kein persistenter „erledigt"-Marker) und ist
 * jederzeit über den „Einrichtung"-Knopf der Shell erneut zu öffnen.
 *
 * Barrierefrei: modaler Dialog (`role="dialog"`, `aria-modal`), Fokusfang
 * innerhalb des Dialogs, Escape schließt, sichtbarer Fokus (globales CSS),
 * semantische Überschriften, aria-Beschriftungen. Keine Remote-Ressource: alle
 * Aktionen laufen über die bestehende, gesandboxte `window.auditwall`-Brücke.
 */

import type { JSX } from 'preact';
import { useCallback, useEffect, useRef, useState } from 'preact/hooks';

import { selbsttestKlasse, selbsttestLabel } from '../shared/selbsttest.js';
import type { SetupAdapter, SetupSelftestResult, SetupStatus } from '../shared/types.js';
import { getApi } from './api.js';
import { formatZeit } from './format.js';
import {
  REDAKTION_MODUS2_TEXT,
  REDAKTION_MODUS3_HINWEIS,
  WIZARD_STEPS,
  WIZARD_TEXTE,
  aktivierungErklaerung,
  adapterTitel,
  adapterAktiv,
  adapterUnterbrochen,
  fortschritt,
  istErsterSchritt,
  istLetzterSchritt,
  naechsterSchritt,
  schrittFortschrittLabel,
  statusPunktAriaLabel,
  statusPunkte,
  vorherigerSchritt,
} from './wizard.js';

/** Eigenschaften des Onboarding-Wizards. */
export interface OnboardingWizardProps {
  /** Ist der Dialog sichtbar? */
  offen: boolean;
  /**
   * Schließt den Dialog (Überspringen / X / Escape / Overlay-Klick). Die App
   * setzt dabei den „erledigt"-Marker, damit sich der Wizard nicht bei jedem
   * Start erneut aufdrängt — er bleibt über „Einrichtung" erreichbar.
   */
  onSchliessen: () => void;
  /** Wird beim Abschluss aufgerufen (setzt den „erledigt"-Marker + schließt). */
  onFertig: () => void;
}

/** Titel-Element-ID (verknüpft Dialog und Überschrift via aria-labelledby). */
const TITEL_ID = 'onboarding-titel';

/** CSS-Selektor für fokussierbare Elemente (für den Fokusfang). */
const FOKUSSIERBAR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function OnboardingWizard(props: OnboardingWizardProps): JSX.Element | null {
  const { offen, onSchliessen, onFertig } = props;
  const [schritt, setSchritt] = useState(0);
  const [status, setStatus] = useState<SetupStatus | null>(null);
  const [statusFehler, setStatusFehler] = useState<string | null>(null);
  const [aktion, setAktion] = useState<string | null>(null);
  const [selftest, setSelftest] = useState<SetupSelftestResult | null>(null);
  const [selftestLaeuft, setSelftestLaeuft] = useState(false);
  const dialogRef = useRef<HTMLDivElement>(null);
  // Element, das den Dialog geöffnet hat (z. B. der „Einrichtung"-Knopf) — beim
  // Schließen wird der Fokus dorthin zurückgegeben (ARIA-APG-Dialog-Muster).
  const vorherigerFokusRef = useRef<HTMLElement | null>(null);

  /** Lädt den Setup-Status neu (nach Öffnen und nach jeder Änderung). */
  const statusLaden = useCallback((): void => {
    getApi()
      .getSetupStatus()
      .then((res) => {
        if (res.ok) {
          setStatus(res.data);
          setStatusFehler(null);
        } else {
          setStatusFehler(res.error.message);
        }
      })
      .catch((f: unknown) => setStatusFehler(f instanceof Error ? f.message : String(f)));
  }, []);

  // Beim Öffnen: auf Schritt 1 zurücksetzen und Status laden.
  useEffect(() => {
    if (offen) {
      setSchritt(0);
      setSelftest(null);
      statusLaden();
    }
  }, [offen, statusLaden]);

  // Fokus verwalten: beim Öffnen das auslösende Element merken und den Fokus in
  // den Dialog ziehen; beim Schließen (Cleanup) den Fokus dorthin zurückgeben,
  // damit ein Tastaturnutzer nicht im <body> landet.
  useEffect(() => {
    if (!offen || dialogRef.current === null) {
      return;
    }
    const aktivVorher = document.activeElement;
    vorherigerFokusRef.current = aktivVorher instanceof HTMLElement ? aktivVorher : null;
    // Den Dialog-Container fokussieren (Screenreader liest Titel/Rolle vor). Der
    // Fokusfang (onKeyDown) behandelt den Container-Zustand ausdrücklich, damit
    // Shift+Tab den Dialog nicht rückwärts verlässt.
    dialogRef.current.focus();
    return () => {
      vorherigerFokusRef.current?.focus();
      vorherigerFokusRef.current = null;
    };
  }, [offen]);

  // Escape schließt, Tab bleibt im Dialog gefangen (modaler Fokusfang).
  const onKeyDown = useCallback(
    (e: JSX.TargetedKeyboardEvent<HTMLDivElement>): void => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onSchliessen();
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
      // Liegt der Fokus (noch) auf dem Dialog-Container selbst (tabindex=-1, z. B.
      // direkt nach dem Öffnen), fängt der Container den Tab ab: Shift+Tab würde
      // sonst rückwärts in den Hintergrund springen und den Fokusfang durchbrechen.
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
    [onSchliessen],
  );

  const adapterSchalten = useCallback((adapter: SetupAdapter, aktivieren: boolean): void => {
    setAktion(`${adapter}:${aktivieren ? 'an' : 'aus'}`);
    getApi()
      .setAdapterEnabled({ adapter, scope: 'user', enabled: aktivieren })
      .then((res) => {
        if (res.ok) {
          setStatus(res.data);
          setStatusFehler(null);
        } else {
          setStatusFehler(res.error.message);
        }
      })
      .catch((f: unknown) => setStatusFehler(f instanceof Error ? f.message : String(f)))
      .finally(() => setAktion(null));
  }, []);

  const selftestStarten = useCallback((): void => {
    setSelftestLaeuft(true);
    getApi()
      .runSetupSelftest()
      .then((res) => {
        if (res.ok) {
          setSelftest(res.data);
        } else {
          setStatusFehler(res.error.message);
        }
      })
      .catch((f: unknown) => setStatusFehler(f instanceof Error ? f.message : String(f)))
      .finally(() => setSelftestLaeuft(false));
  }, []);

  const redaktionSetzen = useCallback((mode: 1 | 2): void => {
    setAktion(`redaktion:${mode}`);
    getApi()
      .setRedactionMode({ mode })
      .then((res) => {
        if (res.ok) {
          setStatus(res.data.status);
          setStatusFehler(null);
        } else {
          setStatusFehler(res.error.message);
        }
      })
      .catch((f: unknown) => setStatusFehler(f instanceof Error ? f.message : String(f)))
      .finally(() => setAktion(null));
  }, []);

  if (!offen) {
    return null;
  }

  const f = fortschritt(schritt);
  const aktuellerSchritt = WIZARD_STEPS[schritt]!;

  const weiter = (): void => {
    if (istLetzterSchritt(schritt)) {
      onFertig();
    } else {
      // Ein Fehler gehört zum aktuellen Schritt — beim Wechsel zurücksetzen,
      // damit er nicht schrittübergreifend hängen bleibt.
      setStatusFehler(null);
      setSchritt((s) => naechsterSchritt(s));
    }
  };
  const zurueck = (): void => {
    setStatusFehler(null);
    setSchritt((s) => vorherigerSchritt(s));
  };

  return (
    <div class="wizard-overlay" onClick={onSchliessen}>
      <div
        class="wizard"
        role="dialog"
        aria-modal="true"
        aria-labelledby={TITEL_ID}
        tabindex={-1}
        ref={dialogRef}
        onKeyDown={onKeyDown}
        onClick={(e) => e.stopPropagation()}
      >
        <div class="wizard__kopf">
          <p class="wizard__fortschritt" aria-hidden="true">
            Schritt {f.nummer} von {f.gesamt}
          </p>
          <div
            class="wizard__balken"
            role="progressbar"
            aria-valuemin={1}
            aria-valuemax={f.gesamt}
            aria-valuenow={f.nummer}
            aria-label={schrittFortschrittLabel(schritt)}
          >
            <div class="wizard__balken-fuellung" style={{ width: `${f.prozent}%` }} />
          </div>
          <button
            type="button"
            class="wizard__schliessen"
            onClick={onSchliessen}
            aria-label="Einrichtung schließen"
          >
            ✕
          </button>
        </div>

        <div class="wizard__inhalt">
          {aktuellerSchritt.id === 'willkommen' && (
            <section aria-labelledby={TITEL_ID}>
              <h2 id={TITEL_ID}>{WIZARD_TEXTE.willkommen.titel}</h2>
              {WIZARD_TEXTE.willkommen.absaetze.map((p, i) => (
                <p key={i}>{p}</p>
              ))}
            </section>
          )}

          {aktuellerSchritt.id === 'status' && (
            <section aria-labelledby={TITEL_ID}>
              <h2 id={TITEL_ID}>{WIZARD_TEXTE.status.titel}</h2>
              <p class="beschreibung">{WIZARD_TEXTE.status.einleitung}</p>
              {statusFehler !== null && (
                <p class="hinweis hinweis--fehler" role="alert">
                  Status konnte nicht gelesen werden: {statusFehler}
                </p>
              )}
              {status !== null && (
                <ul class="wizard-status" aria-label="Einrichtungs-Status">
                  {statusPunkte(status).map((punkt) => (
                    <li
                      key={punkt.id}
                      class={
                        punkt.erfuellt
                          ? 'wizard-status__punkt wizard-status__punkt--ok'
                          : 'wizard-status__punkt'
                      }
                    >
                      <span class="wizard-status__marke" aria-hidden="true">
                        {punkt.erfuellt ? '✓' : '○'}
                      </span>
                      <span>
                        <strong>{punkt.label}</strong>
                        <span class="visually-hidden">. {statusPunktAriaLabel(punkt)}</span>
                        <span class="dezent"> {punkt.hinweis}</span>
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}

          {aktuellerSchritt.id === 'aktivierung' && (
            <section aria-labelledby={TITEL_ID}>
              <h2 id={TITEL_ID}>{WIZARD_TEXTE.aktivierung.titel}</h2>
              <p class="beschreibung">{WIZARD_TEXTE.aktivierung.einleitung}</p>
              {statusFehler !== null && (
                <p class="hinweis hinweis--fehler" role="alert">
                  {statusFehler}
                </p>
              )}
              {status !== null && status.hookHindernis !== null && (
                <p class="hinweis hinweis--fehler">{status.hookHindernis}</p>
              )}
              {status !== null && status.hookHindernis === null && (
                <p class="dezent">Der Hook läuft mit Node.js unter {status.hookNode}.</p>
              )}
              {(['claude', 'codex'] as const).map((adapter) => {
                const aktiv = status !== null && adapterAktiv(status, adapter);
                const unterbrochen = status !== null && adapterUnterbrochen(status, adapter);
                const beschaeftigt = aktion === `${adapter}:an` || aktion === `${adapter}:aus`;
                return (
                  <article class="wizard-adapter" key={adapter}>
                    <h3>{adapterTitel(adapter)}</h3>
                    <ul class="liste">
                      {aktivierungErklaerung(adapter).map((zeile, i) => (
                        <li key={i}>{zeile}</li>
                      ))}
                    </ul>
                    <p class="wizard-adapter__status">
                      Aktueller Zustand:{' '}
                      <span class={aktiv ? 'status--ok' : 'dezent'}>
                        {aktiv
                          ? 'wird aufgezeichnet'
                          : unterbrochen
                            ? 'unterbrochen, der eingetragene Hook startet nicht mehr'
                            : 'nicht aktiv'}
                      </span>
                    </p>
                    <button
                      type="button"
                      class={aktiv ? 'knopf' : 'knopf knopf--primaer'}
                      disabled={
                        status === null || beschaeftigt || (!aktiv && status.hookHindernis !== null)
                      }
                      aria-pressed={aktiv}
                      onClick={() => adapterSchalten(adapter, !aktiv)}
                    >
                      {beschaeftigt
                        ? 'einen Moment …'
                        : aktiv
                          ? `${adapterTitel(adapter)}: abschalten`
                          : `${adapterTitel(adapter)}: einschalten`}
                    </button>
                  </article>
                );
              })}
            </section>
          )}

          {aktuellerSchritt.id === 'selbsttest' && (
            <section aria-labelledby={TITEL_ID}>
              <h2 id={TITEL_ID}>{WIZARD_TEXTE.selbsttest.titel}</h2>
              <p class="beschreibung">{WIZARD_TEXTE.selbsttest.einleitung}</p>
              {statusFehler !== null && (
                <p class="hinweis hinweis--fehler" role="alert">
                  Der Selbsttest konnte nicht ausgeführt werden: {statusFehler}
                </p>
              )}
              <button
                type="button"
                class="knopf knopf--primaer"
                onClick={selftestStarten}
                disabled={selftestLaeuft}
              >
                {selftestLaeuft ? 'Prüfung läuft …' : WIZARD_TEXTE.selbsttest.knopf}
              </button>
              <div aria-live="polite">
                {selftest !== null && (
                  <p class={selbsttestKlasse(selftest.outcome)}>
                    Ergebnis: {selbsttestLabel(selftest.outcome).toUpperCase()}. {selftest.details}{' '}
                    <span class="dezent">({formatZeit(selftest.ranAt)})</span>
                  </p>
                )}
              </div>
            </section>
          )}

          {aktuellerSchritt.id === 'redaktion' && (
            <section aria-labelledby={TITEL_ID}>
              <h2 id={TITEL_ID}>{WIZARD_TEXTE.redaktion.titel}</h2>
              <p class="beschreibung">{WIZARD_TEXTE.redaktion.einleitung}</p>
              {statusFehler !== null && (
                <p class="hinweis hinweis--fehler" role="alert">
                  Der Redaktionsmodus konnte nicht gesetzt werden: {statusFehler}
                </p>
              )}
              <p>{REDAKTION_MODUS2_TEXT}</p>
              <fieldset class="wizard-redaktion">
                <legend>Modus wählen</legend>
                {([1, 2] as const).map((mode) => {
                  const gewaehlt = status?.redactionMode === mode;
                  const beschaeftigt = aktion === `redaktion:${mode}`;
                  return (
                    <label class="schalter schalter--zeile" key={mode}>
                      <input
                        type="radio"
                        name="wizard-redaktion"
                        checked={gewaehlt}
                        disabled={status === null || beschaeftigt}
                        onChange={() => redaktionSetzen(mode)}
                      />
                      <span>
                        {mode === 1
                          ? 'Modus 1 (Minimal: nur Metadaten)'
                          : 'Modus 2 (Standard: Inhalte redigiert)'}
                        {gewaehlt ? ' (aktiv)' : ''}
                      </span>
                    </label>
                  );
                })}
              </fieldset>
              <p class="dezent">{REDAKTION_MODUS3_HINWEIS}</p>
            </section>
          )}

          {aktuellerSchritt.id === 'fertig' && (
            <section aria-labelledby={TITEL_ID}>
              <h2 id={TITEL_ID}>{WIZARD_TEXTE.fertig.titel}</h2>
              {WIZARD_TEXTE.fertig.absaetze.map((p, i) => (
                <p key={i}>{p}</p>
              ))}
            </section>
          )}
        </div>

        <div class="wizard__fuss">
          <button type="button" class="knopf" onClick={onSchliessen}>
            Überspringen
          </button>
          <div class="wizard__fuss-rechts">
            <button
              type="button"
              class="knopf"
              onClick={zurueck}
              disabled={istErsterSchritt(schritt)}
            >
              Zurück
            </button>
            <button type="button" class="knopf knopf--primaer" onClick={weiter}>
              {istLetzterSchritt(schritt) ? 'Fertig' : 'Weiter'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
