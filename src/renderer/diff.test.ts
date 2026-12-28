/**
 * Tests des reinen Diff-Parsers (ohne DOM): Klassifizierung der Zeilen,
 * Statistik und — sicherheitsrelevant — dass gefährliche Inhalte VERBATIM als
 * Text erhalten bleiben (der Renderer escaped sie über Preact-Textknoten, es
 * wird kein HTML/Script erzeugt oder interpretiert).
 */

import { describe, expect, it } from 'vitest';

import {
  MAX_DIFF_ZEILEN,
  diffStatistik,
  diffZeilenKlasse,
  klassifiziereZeile,
  parseUnifiedDiff,
} from './diff.js';

describe('klassifiziereZeile', () => {
  it('erkennt Hinzufügungen, Entfernungen, Hunks und Metazeilen', () => {
    expect(klassifiziereZeile('+neu')).toBe('add');
    expect(klassifiziereZeile('-weg')).toBe('del');
    expect(klassifiziereZeile('@@ -1,2 +1,3 @@')).toBe('hunk');
    expect(klassifiziereZeile('diff --git a/x b/x')).toBe('meta');
    expect(klassifiziereZeile('+++ b/x')).toBe('meta');
    expect(klassifiziereZeile('--- a/x')).toBe('meta');
    expect(klassifiziereZeile(' unverändert')).toBe('context');
  });
});

describe('parseUnifiedDiff', () => {
  it('parst einen einfachen Diff und zählt +/-', () => {
    const text = 'diff --git a/f b/f\n@@ -1 +1,2 @@\n-alt\n+neu1\n+neu2\n kontext\n';
    const zeilen = parseUnifiedDiff(text);
    expect(zeilen.map((z) => z.art)).toEqual(['meta', 'hunk', 'del', 'add', 'add', 'context']);
    expect(diffStatistik(zeilen)).toEqual({ hinzugefuegt: 2, entfernt: 1 });
  });

  it('bewahrt gefährliche Zeichen verbatim (kein HTML-Einschleusen)', () => {
    const boese = '+<img src=x onerror=alert(1)>';
    const zeilen = parseUnifiedDiff(`${boese}\n`);
    expect(zeilen).toHaveLength(1);
    expect(zeilen[0]?.art).toBe('add');
    // Der Rohtext bleibt unverändert — der Parser interpretiert kein Markup.
    expect(zeilen[0]?.text).toBe(boese);
  });

  it('begrenzt die Zeilenzahl (Anzeige-DoS-Schutz)', () => {
    const viele = Array.from({ length: MAX_DIFF_ZEILEN + 50 }, () => ' x').join('\n');
    expect(parseUnifiedDiff(viele).length).toBe(MAX_DIFF_ZEILEN);
  });
});

describe('diffZeilenKlasse', () => {
  it('erzeugt stabile CSS-Klassennamen', () => {
    expect(diffZeilenKlasse('add')).toBe('diffzeile diffzeile--add');
    expect(diffZeilenKlasse('del')).toBe('diffzeile diffzeile--del');
  });
});
