/**
 * Reine Logik + Textbausteine des Onboarding-Wizards.
 *
 * ohne Preact-/DOM-Abhängigkeit, damit die Schrittfolge, die
 * Fortschrittsanzeige, die „erledigt"-Marker-Entscheidung, die Ableitung der
 * Status-Häkchen aus {@link SetupStatus} und die (ehrlichen)
 * Barrierefreiheits-Textbausteine als reine Funktionen unter vitest getestet
 * werden können — ohne Electron-Fenster, ohne jsdom.
 *
 * Der Wizard verspricht nichts Unhaltbares. Er
 * spricht von „tamper-evident" (nachträgliche Änderungen werden erkennbar),
 * NICHT von „manipulationssicher"; er benennt die Codex-Grenze offen; und er
 * sagt klar, dass NICHTS den Rechner verlässt und es NICHTS herunterzuladen
 * gibt. Der Test {@link ./wizard.test.ts} sichert diese Zusagen ab.
 */

import type { SetupAdapter, SetupStatus } from '../shared/types.js';

/** Bekannte Wizard-Schritte (Reihenfolge = Anzeige-/Navigationsreihenfolge). */
export const WIZARD_STEPS = [
  { id: 'willkommen', titel: 'Willkommen' },
  { id: 'status', titel: 'Status' },
  { id: 'aktivierung', titel: 'Aufzeichnung aktivieren' },
  { id: 'selbsttest', titel: 'Netzwerk-Selbsttest' },
  { id: 'redaktion', titel: 'Redaktion' },
  { id: 'fertig', titel: 'Fertig' },
] as const;

/** Ein gültiger Schritt-Bezeichner. */
export type WizardStepId = (typeof WIZARD_STEPS)[number]['id'];

/** Anzahl der Schritte (Single Source of Truth für Navigation und Fortschritt). */
export function anzahlSchritte(): number {
  return WIZARD_STEPS.length;
}

/** Klemmt einen beliebigen Index fail-safe in den gültigen Bereich [0, n-1]. */
export function klemmeIndex(index: number): number {
  const max = anzahlSchritte() - 1;
  if (!Number.isFinite(index) || index < 0) {
    return 0;
  }
  return index > max ? max : Math.floor(index);
}

/** Ist der Index der erste Schritt? */
export function istErsterSchritt(index: number): boolean {
  return klemmeIndex(index) === 0;
}

/** Ist der Index der letzte Schritt (Abschluss)? */
export function istLetzterSchritt(index: number): boolean {
  return klemmeIndex(index) === anzahlSchritte() - 1;
}

/** Nächster Schritt (am Ende geklemmt — kein Überlauf). */
export function naechsterSchritt(index: number): number {
  return klemmeIndex(klemmeIndex(index) + 1);
}

/** Vorheriger Schritt (am Anfang geklemmt — kein Unterlauf). */
export function vorherigerSchritt(index: number): number {
  return klemmeIndex(klemmeIndex(index) - 1);
}

/** Fortschritt eines Schritts (1-basiert für Anzeige, plus Prozentwert). */
export interface Fortschritt {
  /** 1-basierte Schrittnummer (Schritt {nummer} von {gesamt}). */
  nummer: number;
  gesamt: number;
  /** Ganzzahliger Prozentwert (0–100), gerundet. */
  prozent: number;
}

/** Berechnet den Fortschritt für einen (geklemmten) Schritt-Index. */
export function fortschritt(index: number): Fortschritt {
  const i = klemmeIndex(index);
  const gesamt = anzahlSchritte();
  return {
    nummer: i + 1,
    gesamt,
    prozent: Math.round(((i + 1) / gesamt) * 100),
  };
}

/** Vorlese-/Fortschrittsbeschriftung (aria) — „Schritt X von Y: Titel". */
export function schrittFortschrittLabel(index: number): string {
  const i = klemmeIndex(index);
  const f = fortschritt(i);
  const titel = WIZARD_STEPS[i]?.titel ?? '';
  return `Schritt ${f.nummer} von ${f.gesamt}: ${titel}`;
}

// ---------------------------------------------------------------------------
// „Onboarding erledigt"-Marker
//
// Der Marker wird lokal persistiert (kein Netz, kein Konto). Wir nutzen einen
// kleinen, einspritzbaren {@link MarkerSpeicher} — so bleibt die Entscheidung
// „erscheint der Wizard automatisch?" eine reine, testbare Funktion, und die App
// hinterlegt den Marker im lokalen `localStorage` des gesandboxten Renderers
// (persistent pro App-Herkunft, verlässt den Rechner nie).
// ---------------------------------------------------------------------------

/** Schlüssel des persistenten Onboarding-Markers. */
export const ONBOARDING_MARKER_SCHLUESSEL = 'auditwall.onboarding.erledigt';

/** Kleiner, einspritzbarer Persistenz-Adapter für den „erledigt"-Marker. */
export interface MarkerSpeicher {
  /** true, wenn der Marker gesetzt ist (Onboarding bereits abgeschlossen). */
  lesen(): boolean;
  /** Setzt den Marker (Onboarding abgeschlossen). */
  schreiben(): void;
  /** Entfernt den Marker (z. B. für einen erneuten Durchlauf). */
  loeschen(): void;
}

/**
 * Prüft, ob mindestens ein Adapter (Claude/Codex) in irgendeinem Scope den
 * auditwall-Hook installiert hat — dann ist der Rechner nicht mehr „frisch".
 */
export function irgendeinAdapterInstalliert(status: SetupStatus): boolean {
  return (
    status.claude.installedUser ||
    status.claude.installedProject ||
    status.codex.installedUser ||
    status.codex.installedProject
  );
}

/**
 * Entscheidet rein (ohne Seiteneffekt), ob der Wizard beim Start automatisch
 * erscheinen soll. Kriterium: frischer Zustand = der persistente
 * „erledigt"-Marker fehlt UND es ist noch KEIN Adapter installiert. Ist der
 * Status unbekannt (`null`, z. B. IPC-Fehler), drängt sich der Wizard NICHT auf.
 */
export function sollWizardAutomatischOeffnen(
  status: SetupStatus | null,
  markerGesetzt: boolean,
): boolean {
  if (markerGesetzt) {
    return false;
  }
  if (status === null) {
    return false;
  }
  return !irgendeinAdapterInstalliert(status);
}

/**
 * `localStorage`-gestützter Marker für den Renderer. Alle Zugriffe sind
 * fail-safe gekapselt (fehlender/gesperrter Storage ⇒ „nicht erledigt", ohne
 * Ausnahme) — der Wizard bleibt dann eben sichtbar, statt die App zu stören.
 */
export function localStorageMarker(): MarkerSpeicher {
  return {
    lesen(): boolean {
      try {
        return window.localStorage.getItem(ONBOARDING_MARKER_SCHLUESSEL) === '1';
      } catch {
        return false;
      }
    },
    schreiben(): void {
      try {
        window.localStorage.setItem(ONBOARDING_MARKER_SCHLUESSEL, '1');
      } catch {
        // Persistenz nicht verfügbar — kein Fehler nach außen, der Wizard
        // erscheint beim nächsten Start ggf. erneut (harmlos).
      }
    },
    loeschen(): void {
      try {
        window.localStorage.removeItem(ONBOARDING_MARKER_SCHLUESSEL);
      } catch {
        // ignoriert (siehe schreiben)
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Status-Häkchen (Schritt 2)
// ---------------------------------------------------------------------------

/** Ein einzelner Status-Punkt mit grünem/grauem Häkchen. */
export interface StatusPunkt {
  /** Stabiler Bezeichner (für React-Key/Tests). */
  id: string;
  label: string;
  /** true ⇒ grünes Häkchen, false ⇒ graues (noch offen). */
  erfuellt: boolean;
  /** Kurzer, Zusatz (kein absoluter Pfad). */
  hinweis: string;
}

/** Ist für den Agenten irgendwo ein Hook eingetragen, der auch starten kann? */
export function adapterAktiv(status: SetupStatus, adapter: SetupAdapter): boolean {
  const s = status[adapter];
  return (s.installedUser && !s.brokenUser) || (s.installedProject && !s.brokenProject);
}

/** Startet ein eingetragener Hook ein Programm oder Skript, das es nicht mehr gibt? */
export function adapterUnterbrochen(status: SetupStatus, adapter: SetupAdapter): boolean {
  return status[adapter].brokenUser || status[adapter].brokenProject;
}

/** Hinweis im Status-Schritt zu einem Hook, der ins Leere zeigt. */
const HOOK_FEHLT_HINWEIS =
  'Der Hook ist eingetragen, sein Programm oder Skript gibt es aber nicht mehr. Schalte die ' +
  'Aufzeichnung im nächsten Schritt neu ein.';

/**
 * Leitet aus {@link SetupStatus} die vier Status-Häkchen für Schritt 2 ab:
 * Audit-Ordner, Signaturschlüssel, Claude aktiv, Codex aktiv. Nutzt nur die
 * bereits redigierten Werte (`auditRoot` ist nur der Basisname — kein Pfad-Leak).
 */
export function statusPunkte(status: SetupStatus): StatusPunkt[] {
  const claude = adapterAktiv(status, 'claude');
  const codex = adapterAktiv(status, 'codex');
  return [
    {
      id: 'audit-ordner',
      label: 'Audit-Ordner vorhanden',
      erfuellt: status.auditRoot.length > 0,
      hinweis:
        status.auditRoot.length > 0
          ? `Deine Belege liegen lokal im Ordner „${status.auditRoot}".`
          : 'Wird beim ersten Aufzeichnen lokal angelegt.',
    },
    {
      id: 'schluessel',
      label: 'Signaturschlüssel vorhanden',
      erfuellt: status.keysPresent,
      hinweis: status.keysPresent
        ? 'Ein lokales Schlüsselpaar signiert deine Export-Pakete.'
        : 'Wird lokal erzeugt, sobald du das erste Paket exportierst.',
    },
    {
      id: 'claude',
      label: 'Claude Code wird aufgezeichnet',
      erfuellt: claude,
      hinweis: claude
        ? 'Der Aufzeichnungs-Hook ist eingetragen.'
        : adapterUnterbrochen(status, 'claude')
          ? HOOK_FEHLT_HINWEIS
          : 'Noch nicht aktiviert, im nächsten Schritt einschaltbar.',
    },
    {
      id: 'codex',
      label: 'Codex wird aufgezeichnet',
      erfuellt: codex,
      hinweis: codex
        ? 'Der Aufzeichnungs-Hook ist eingetragen. Er läuft, sobald du ihm in Codex mit „/hooks" vertraut hast.'
        : adapterUnterbrochen(status, 'codex')
          ? HOOK_FEHLT_HINWEIS
          : 'Optional, im nächsten Schritt einschaltbar.',
    },
  ];
}

/** Vorlese-Text eines Status-Punkts (aria) — ehrlich, ohne Symbol-Rätsel. */
export function statusPunktAriaLabel(punkt: StatusPunkt): string {
  return `${punkt.label}: ${punkt.erfuellt ? 'erledigt' : 'noch offen'}. ${punkt.hinweis}`;
}

// ---------------------------------------------------------------------------
// Ehrliche Textbausteine (in einfacher Sprache)
// ---------------------------------------------------------------------------

/** Zentrale, Textbausteine des Wizards (deutsch, einfache Sprache). */
export const WIZARD_TEXTE = {
  willkommen: {
    titel: 'Willkommen bei AuditWall',
    absaetze: [
      'AuditWall führt eine lokale Akte über die Arbeit deiner ' +
        'KI-Coding-Agenten (Claude Code und Codex).',
      'Nachträgliche Änderungen an den Belegen werden bei der Prüfung ' +
        'erkennbar. Technisch unmöglich sind sie damit NICHT.',
      'Kostenlos, ohne Konto, ohne Netz. Alles bleibt auf diesem Rechner, ' +
        'nichts wird hochgeladen, und es gibt nichts herunterzuladen.',
    ],
  },
  status: {
    titel: 'Das ist dein aktueller Stand',
    einleitung:
      'Grün heißt „erledigt", grau heißt „noch offen". Du kannst jeden Punkt ' +
      'jederzeit hier oder über „Einrichtung" ändern.',
  },
  aktivierung: {
    titel: 'Aufzeichnung aktivieren',
    einleitung:
      'Hier schaltest du die Aufzeichnung je Agent ein oder aus. Lies vorher ' +
      'kurz, was dabei passiert.',
  },
  selbsttest: {
    titel: 'Netzwerk-Selbsttest',
    einleitung:
      'AuditWall öffnet keinen Port und baut keine Verbindung auf. Prüf ' +
      'das selbst, der Test läuft lokal auf deinem Rechner.',
    knopf: 'Jetzt prüfen (kein Port, keine Verbindung)',
  },
  redaktion: {
    titel: 'Redaktion',
    einleitung:
      'Die Redaktion entscheidet, wie viel Inhalt in der Akte landet. Standard ' + 'ist Modus 2.',
  },
  fertig: {
    titel: 'Du bist startklar',
    absaetze: [
      'Sobald du in Claude Code arbeitest, erscheinen deine Sessions hier links ' +
        'live, auch mehrere gleichzeitig.',
      'Du hast gerade keine echte Session? Du kannst dir jederzeit die ' +
        'Demo-Daten ansehen, um die Ansichten kennenzulernen.',
    ],
  },
} as const;

/**
 * Erklärung, was das Aktivieren eines Adapters bewirkt — VOR dem
 * Einschalten anzuzeigen. Benennt die Datei-Änderung (mit Backup), die
 * Abschaltbarkeit, die kleine Zeit-Kosten und die Lokalität; für Codex zusätzlich
 * den Schritt, ohne den Codex die Hooks nicht ausführt, und die Grenze bei Rückfragen.
 */
export function aktivierungErklaerung(adapter: SetupAdapter): string[] {
  const gemeinsam = [
    'Du kannst die Aufzeichnung jederzeit rückstandsfrei wieder abschalten.',
    'Jeder Werkzeug-Aufruf dauert etwa 150 bis 500 ms länger, je nach Rechner und Auslastung.',
    'Nichts verlässt deinen Rechner, und es gibt nichts herunterzuladen.',
  ];
  if (adapter === 'claude') {
    return [
      'Es wird ein Aufzeichnungs-Hook in „~/.claude/settings.json" eingetragen ' +
        '(zusammengeführt, vorhandene Einträge bleiben; vorher wird ein Backup angelegt).',
      ...gemeinsam,
    ];
  }
  return [
    'Es wird ein Aufzeichnungs-Hook in „.codex/hooks.json" eingetragen ' +
      '(zusammengeführt, vorhandene Einträge bleiben; vorher wird ein Backup angelegt).',
    'Danach in Codex „/hooks" eingeben und den Einträgen von AuditWall vertrauen. Vorher führt ' +
      'Codex sie nicht aus, und es wird nichts aufgezeichnet.',
    'Sperren setzt Codex um. Eine Rückfrage kann AuditWall dort nicht auslösen, es erscheint ' +
      'nur eine Warnung.',
    ...gemeinsam,
  ];
}

/** Deutscher Titel eines Adapters (für Schalter und aria). */
export function adapterTitel(adapter: SetupAdapter): string {
  return adapter === 'claude' ? 'Claude Code aufzeichnen' : 'Codex aufzeichnen';
}

/** Kurzbeschreibung des Standard-Redaktionsmodus (Modus 2). */
export const REDAKTION_MODUS2_TEXT =
  'Modus 2 (Standard) redigiert Inhalte: Werte wie Schlüssel, Token und ' +
  'offensichtliche Geheimnisse werden ersetzt, Struktur und Metadaten bleiben. ' +
  'Grenze: Eine Redaktion nach Mustern erkennt nicht jedes Geheimnis. ' +
  'Prüf sensible Exporte vor der Weitergabe.';

/** Hinweis, warum Modus 3 nicht im Wizard aktiviert wird. */
export const REDAKTION_MODUS3_HINWEIS =
  'Modus 3 (Vollbeleg) speichert Rohinhalte verschlüsselt und verlangt eine ' +
  'lokale Passphrase. Du richtest ihn außerhalb dieses Assistenten ein.';
