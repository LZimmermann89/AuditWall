import { describe, expect, it } from 'vitest';

import { dateiAenderungenText, dateiZeile } from './dateiaenderungen.js';

const datei = { path: 'a.ts', change: 'modified', changedBefore: false } as const;

describe('dateiZeile', () => {
  it('nennt Art und frühere Bearbeitung', () => {
    expect(dateiZeile(datei)).toBe('a.ts (geändert)');
    expect(dateiZeile({ ...datei, change: 'created' })).toBe('a.ts (neu)');
    expect(dateiZeile({ ...datei, change: 'deleted' })).toBe('a.ts (gelöscht)');
    expect(dateiZeile({ ...datei, changedBefore: true })).toBe(
      'a.ts (geändert, schon vorher bearbeitet)',
    );
  });
});

describe('dateiAenderungenText', () => {
  const text = (total: number, anzahl: number, seitVorDerAktion = true): string =>
    dateiAenderungenText({
      seitVorDerAktion,
      total,
      files: Array.from({ length: anzahl }, () => datei),
    });

  it('sagt, womit verglichen wurde', () => {
    expect(text(1, 1)).toBe('Während der Aktion geändert: 1 Datei.');
    expect(text(2, 2)).toBe('Während der Aktion geändert: 2 Dateien.');
    expect(text(2, 2, false)).toBe(
      'Seit dem letzten Commit geändert: 2 Dateien. Der Stand vor der Aktion fehlt, darum kann auch Früheres dabei sein.',
    );
  });

  it('behauptet ohne Vorstand nicht, die Aktion habe nichts geändert', () => {
    expect(text(0, 0)).toBe('Während der Aktion hat sich keine Datei geändert.');
    expect(text(0, 0, false)).toBe('Keine Datei weicht vom letzten Commit ab.');
  });

  it('nennt fehlende und gekürzte Namen', () => {
    expect(text(3, 0)).toContain('Die Namen stehen im Minimalmodus nicht in der Akte.');
    expect(text(300, 200)).toContain('300 Dateien. Genannt sind die ersten 200.');
  });
});
