import { describe, expect, it } from 'vitest';

import { selbsttestKlasse, selbsttestLabel } from './selbsttest.js';

describe('Anzeige des Selbsttests', () => {
  it('zeigt nur einen bestandenen Test grün', () => {
    const stati = ['bestanden', 'unvollstaendig', 'uebersprungen', 'fehlgeschlagen', 'hinweis'];
    expect(stati.filter((status) => selbsttestKlasse(status) === 'status--ok')).toEqual([
      'bestanden',
    ]);
    expect(selbsttestKlasse('unvollstaendig')).toBe('status--warnung');
    expect(selbsttestKlasse('fehlgeschlagen')).toBe('status--fehler');
  });

  it('nennt den Ausgang in lesbaren Worten', () => {
    expect(selbsttestLabel('unvollstaendig')).toBe('unvollständig');
    expect(selbsttestLabel('uebersprungen')).toBe('ohne Ergebnis');
    expect(selbsttestLabel('bestanden')).toBe('bestanden');
  });
});
