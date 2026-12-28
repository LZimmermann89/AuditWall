import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { wirktZufaellig } from './zufall.js';

/** Wiederholbare Zufallsfolge aus einem Zeichenvorrat. */
function zufallswert(vorrat: string, laenge: number, saat: number): string {
  let wert = '';
  for (let block = 0; wert.length < laenge; block += 1) {
    for (const byte of createHash('sha256').update(`${saat}/${block}`).digest()) {
      // Bytes oberhalb des letzten vollen Vielfachen verzerrten die Verteilung.
      if (byte < 256 - (256 % vorrat.length)) wert += vorrat[byte % vorrat.length];
    }
  }
  return wert.slice(0, laenge);
}

const KLEIN = 'abcdefghijklmnopqrstuvwxyz';
const ZIFFERN = '0123456789';

describe('wirktZufaellig', () => {
  it.each([
    ['Groß, klein, Ziffern', KLEIN + KLEIN.toUpperCase() + ZIFFERN, 32],
    ['base64url', `${KLEIN}${KLEIN.toUpperCase()}${ZIFFERN}-_`, 43],
    ['klein und Ziffern', KLEIN + ZIFFERN, 32],
    ['nur Buchstaben', KLEIN + KLEIN.toUpperCase(), 32],
  ])('erkennt Zufallswerte: %s', (_, vorrat, laenge) => {
    const werte = Array.from({ length: 1000 }, (_unbenutzt, saat) =>
      zufallswert(vorrat, laenge, saat),
    );
    const uebersehen = werte.filter((wert) => !wirktZufaellig(wert));
    expect(uebersehen.length).toBeLessThan(15);
  });

  it.each([
    'ADAPTER-ABDECKUNG-2026-12-26',
    'benutzer-einstellungen-dialog.test.tsx',
    'BenutzerEinstellungenDialogProvider',
    'node_modules/.pnpm/vitest@4.1.12/node_modules/vitest',
    'Kreislaufwirtschaftsgesetz_Zusammenfassung_Endfassung',
    'HTMLParserFactoryConfiguration',
    'GibMirDenTagMitDemWert',
    '2026-12-26T10-15-00Z_messung_der_laufzeit',
    'zeit_2026-12-26T10:15:00.123Z_ende_der_messung',
  ])('hält einen zusammengesetzten Namen nicht für zufällig: %s', (name) => {
    expect(wirktZufaellig(name)).toBe(false);
  });

  it('zählt UUIDs und Prüfsummen in einem Namen nicht mit', () => {
    expect(wirktZufaellig('projekt/3f2a91c4-7b1e-4d0a-9c55-0a1b2c3d4e5f/sitzung')).toBe(false);
    expect(wirktZufaellig('aktionen/pruefen@11bd71901bbe5b1630ceea73d27597364c9af683')).toBe(false);
  });

  it('findet den Schlüssel in einem langen Namen', () => {
    const schluessel = zufallswert(KLEIN + KLEIN.toUpperCase() + ZIFFERN, 24, 1);
    const name = 'sicherung-der-gesamten-datenbank-vom-letzten-wochenende';
    expect(wirktZufaellig(name)).toBe(false);
    expect(wirktZufaellig(`${name}-${schluessel}`)).toBe(true);
  });

  it('bewertet kurze Werte und reine Trennzeichen nie als zufällig', () => {
    expect(wirktZufaellig('aB3xK9mQ2vL7wR5')).toBe(false);
    expect(wirktZufaellig('aB3xK9mQ2vL7wR5t')).toBe(true);
    expect(wirktZufaellig('')).toBe(false);
    expect(wirktZufaellig('-'.repeat(50))).toBe(false);
  });
});
