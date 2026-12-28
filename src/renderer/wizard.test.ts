/**
 * Tests der reinen Onboarding-Wizard-Logik (ohne DOM, ohne Electron):
 * Schrittfolge/Fortschritt, „erledigt"-Marker-Entscheidung, Ableitung der
 * Status-Häkchen aus getSetupStatus und die Textbausteine.
 */

import { describe, expect, it } from 'vitest';

import type { SetupStatus } from '../shared/types.js';
import {
  REDAKTION_MODUS2_TEXT,
  REDAKTION_MODUS3_HINWEIS,
  WIZARD_STEPS,
  WIZARD_TEXTE,
  aktivierungErklaerung,
  anzahlSchritte,
  adapterAktiv,
  adapterUnterbrochen,
  fortschritt,
  irgendeinAdapterInstalliert,
  istErsterSchritt,
  istLetzterSchritt,
  klemmeIndex,
  naechsterSchritt,
  schrittFortschrittLabel,
  sollWizardAutomatischOeffnen,
  statusPunktAriaLabel,
  statusPunkte,
  vorherigerSchritt,
  type MarkerSpeicher,
} from './wizard.js';

/** Einspritzbarer In-Memory-Marker (ersetzt localStorage in den Tests). */
function fakeMarker(initial = false): MarkerSpeicher & { gesetzt: boolean } {
  const zustand = { gesetzt: initial };
  return {
    gesetzt: zustand.gesetzt,
    lesen(): boolean {
      return zustand.gesetzt;
    },
    schreiben(): void {
      zustand.gesetzt = true;
    },
    loeschen(): void {
      zustand.gesetzt = false;
    },
  };
}

/** Eintrag eines Agenten; ohne Angabe ist nichts eingetragen. */
function adapter(overrides: Partial<SetupStatus['claude']> = {}): SetupStatus['claude'] {
  return {
    installedUser: false,
    installedProject: false,
    brokenUser: false,
    brokenProject: false,
    ...overrides,
  };
}

function baueStatus(overrides: Partial<SetupStatus> = {}): SetupStatus {
  return {
    auditRoot: '.auditwall-data',
    keysPresent: false,
    claude: adapter(),
    codex: adapter(),
    hookNode: '/opt/homebrew/bin/node',
    hookHindernis: null,
    lastSelftest: null,
    redactionMode: 2,
    ...overrides,
  };
}

describe('Schrittfolge', () => {
  it('hat genau sechs Schritte in der geforderten Reihenfolge', () => {
    expect(anzahlSchritte()).toBe(6);
    expect(WIZARD_STEPS.map((s) => s.id)).toEqual([
      'willkommen',
      'status',
      'aktivierung',
      'selbsttest',
      'redaktion',
      'fertig',
    ]);
  });

  it('erkennt ersten und letzten Schritt', () => {
    expect(istErsterSchritt(0)).toBe(true);
    expect(istErsterSchritt(1)).toBe(false);
    expect(istLetzterSchritt(5)).toBe(true);
    expect(istLetzterSchritt(4)).toBe(false);
  });

  it('navigiert vor und zurück und klemmt an den Rändern (kein Über-/Unterlauf)', () => {
    expect(naechsterSchritt(0)).toBe(1);
    expect(naechsterSchritt(5)).toBe(5);
    expect(vorherigerSchritt(3)).toBe(2);
    expect(vorherigerSchritt(0)).toBe(0);
  });

  it('klemmt beliebige/ungültige Indizes fail-safe', () => {
    expect(klemmeIndex(-4)).toBe(0);
    expect(klemmeIndex(99)).toBe(5);
    expect(klemmeIndex(Number.NaN)).toBe(0);
    expect(klemmeIndex(2.7)).toBe(2);
  });
});

describe('Fortschritt', () => {
  it('meldet 1-basierte Nummer, Gesamtzahl und Prozent', () => {
    expect(fortschritt(0)).toEqual({ nummer: 1, gesamt: 6, prozent: 17 });
    expect(fortschritt(5)).toEqual({ nummer: 6, gesamt: 6, prozent: 100 });
  });

  it('steigt streng monoton über die Schritte', () => {
    const prozente = WIZARD_STEPS.map((_, i) => fortschritt(i).prozent);
    for (let i = 1; i < prozente.length; i += 1) {
      expect(prozente[i]).toBeGreaterThan(prozente[i - 1] as number);
    }
    expect(prozente[prozente.length - 1]).toBe(100);
  });

  it('liefert ein ausformuliertes aria-Fortschrittslabel', () => {
    expect(schrittFortschrittLabel(0)).toBe('Schritt 1 von 6: Willkommen');
    expect(schrittFortschrittLabel(5)).toBe('Schritt 6 von 6: Fertig');
  });
});

describe('„erledigt"-Marker-Entscheidung', () => {
  it('erscheint bei frischem Zustand (kein Marker, kein Adapter)', () => {
    const marker = fakeMarker(false);
    expect(sollWizardAutomatischOeffnen(baueStatus(), marker.lesen())).toBe(true);
  });

  it('erscheint NICHT nach Abschluss (Marker gesetzt), selbst ohne Adapter', () => {
    const marker = fakeMarker(false);
    marker.schreiben();
    expect(sollWizardAutomatischOeffnen(baueStatus(), marker.lesen())).toBe(false);
  });

  it('erscheint NICHT, wenn bereits ein Adapter installiert ist (nicht frisch)', () => {
    const status = baueStatus({
      claude: adapter({ installedUser: true, installedProject: false }),
    });
    expect(sollWizardAutomatischOeffnen(status, false)).toBe(false);
  });

  it('drängt sich bei unbekanntem Status (IPC-Fehler ⇒ null) nicht auf', () => {
    expect(sollWizardAutomatischOeffnen(null, false)).toBe(false);
  });

  it('erkennt jeden Adapter/Scope als „installiert"', () => {
    expect(irgendeinAdapterInstalliert(baueStatus())).toBe(false);
    expect(
      irgendeinAdapterInstalliert(
        baueStatus({ codex: adapter({ installedUser: false, installedProject: true }) }),
      ),
    ).toBe(true);
  });

  it('der In-Memory-Marker verhält sich wie erwartet (lesen/schreiben/loeschen)', () => {
    const marker = fakeMarker(false);
    expect(marker.lesen()).toBe(false);
    marker.schreiben();
    expect(marker.lesen()).toBe(true);
    marker.loeschen();
    expect(marker.lesen()).toBe(false);
  });
});

describe('Statusdarstellung aus getSetupStatus', () => {
  it('leitet vier Häkchen ab (Ordner, Schlüssel, Claude, Codex)', () => {
    const punkte = statusPunkte(baueStatus());
    expect(punkte.map((p) => p.id)).toEqual(['audit-ordner', 'schluessel', 'claude', 'codex']);
  });

  it('setzt Häkchen entsprechend dem Status (grün/grau)', () => {
    const status = baueStatus({
      keysPresent: true,
      claude: adapter({ installedUser: true, installedProject: false }),
    });
    const punkte = statusPunkte(status);
    const byId = Object.fromEntries(punkte.map((p) => [p.id, p.erfuellt]));
    expect(byId).toEqual({
      'audit-ordner': true,
      schluessel: true,
      claude: true,
      codex: false,
    });
  });

  it('erkennt Adapter-Aktivität über beide Scopes', () => {
    const status = baueStatus({ claude: adapter({ installedProject: true }) });
    expect(adapterAktiv(status, 'claude')).toBe(true);
    expect(adapterAktiv(status, 'codex')).toBe(false);
  });

  it('zählt einen Hook, der ins Leere zeigt, nicht als aktiv und nennt den Ausweg', () => {
    const kaputt = adapter({ installedUser: true, brokenUser: true });
    const status = baueStatus({ claude: kaputt, codex: kaputt });
    for (const agent of ['claude', 'codex'] as const) {
      expect(adapterAktiv(status, agent)).toBe(false);
      expect(adapterUnterbrochen(status, agent)).toBe(true);
      const punkt = statusPunkte(status).find((p) => p.id === agent);
      expect(punkt).toMatchObject({ erfuellt: false });
      expect(punkt?.hinweis).toContain('im nächsten Schritt neu ein');
    }
    const daneben = baueStatus({ claude: { ...kaputt, installedProject: true } });
    expect(adapterAktiv(daneben, 'claude')).toBe(true);
  });

  it('nennt den Audit-Ordner-Basisnamen im Hinweis (kein absoluter Pfad)', () => {
    const punkt = statusPunkte(baueStatus({ auditRoot: '.auditwall-data' }))[0];
    expect(punkt?.hinweis).toContain('.auditwall-data');
    expect(punkt?.hinweis).not.toContain('/');
  });

  it('formuliert ein ehrliches aria-Label je Punkt (erledigt/noch offen)', () => {
    const [ordner] = statusPunkte(baueStatus({ auditRoot: 'x' }));
    expect(statusPunktAriaLabel({ ...ordner!, erfuellt: true })).toContain('erledigt');
    expect(statusPunktAriaLabel({ ...ordner!, erfuellt: false })).toContain('noch offen');
  });
});

describe('Barrierefreiheits- und Ehrlichkeits-Textbausteine', () => {
  it('Willkommen ist ehrlich: lokal, kostenlos, kein Konto, nichts hochgeladen', () => {
    const text = WIZARD_TEXTE.willkommen.absaetze.join(' ');
    expect(text).toContain('lokale');
    expect(text).toContain('Konto');
    expect(text).toContain('nichts wird hochgeladen');
    expect(text).toContain('nichts herunterzuladen');
  });

  it('nennt Änderungen erkennbar und verspricht KEINE Unmöglichkeit', () => {
    const text = WIZARD_TEXTE.willkommen.absaetze.join(' ');
    expect(text).toContain('erkennbar');
    expect(text).toContain('Technisch unmöglich sind sie damit NICHT');
  });

  it('Claude-Aktivierung erklärt Datei, Backup, Abschaltbarkeit, Wartezeit und Lokalität', () => {
    const text = aktivierungErklaerung('claude').join(' ');
    expect(text).toContain('~/.claude/settings.json');
    expect(text).toContain('Backup');
    expect(text).toContain('abschalten');
    expect(text).toContain('150 bis 500 ms');
    expect(text).toContain('Nichts verlässt deinen Rechner');
    expect(text).toContain('nichts herunterzuladen');
  });

  it('Codex-Aktivierung benennt die Datei und die offene Grenze ehrlich', () => {
    const text = aktivierungErklaerung('codex').join(' ');
    expect(text).toContain('.codex/hooks.json');
    expect(text).toContain('in Codex „/hooks" eingeben');
    expect(text).toContain('Rückfrage kann AuditWall dort nicht auslösen');
  });

  it('Redaktion erklärt Modus 2 als Standard mit ehrlicher Grenze', () => {
    expect(REDAKTION_MODUS2_TEXT).toContain('Modus 2 (Standard)');
    expect(REDAKTION_MODUS2_TEXT).toContain('Grenze');
    expect(REDAKTION_MODUS3_HINWEIS).toContain('Passphrase');
  });

  it('Fertig verweist auf Live-Sessions links und die Demo', () => {
    const text = WIZARD_TEXTE.fertig.absaetze.join(' ');
    expect(text).toContain('live');
    expect(text).toContain('Demo');
  });

  it('verwendet keine verbotenen Übertreibungen in den Textbausteinen', () => {
    const alle = [
      ...WIZARD_TEXTE.willkommen.absaetze,
      WIZARD_TEXTE.status.einleitung,
      WIZARD_TEXTE.aktivierung.einleitung,
      WIZARD_TEXTE.selbsttest.einleitung,
      WIZARD_TEXTE.redaktion.einleitung,
      ...WIZARD_TEXTE.fertig.absaetze,
      ...aktivierungErklaerung('claude'),
      ...aktivierungErklaerung('codex'),
      REDAKTION_MODUS2_TEXT,
      REDAKTION_MODUS3_HINWEIS,
    ].join(' ');
    // „manipulationssicher" nur als ausdrückliche Verneinung erlaubt.
    expect(alle).not.toMatch(/manipulationssicher/);
    expect(alle).not.toContain('vollständig');
  });
});
