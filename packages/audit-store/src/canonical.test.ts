import { describe, expect, it } from 'vitest';

import { canonicalJson } from './canonical.js';

describe('canonicalJson', () => {
  it('sortiert Objekt-Schlüssel alphabetisch und lässt Whitespace weg', () => {
    expect(canonicalJson({ b: 1, a: 2, c: 3 })).toBe('{"a":2,"b":1,"c":3}');
  });

  it('sortiert rekursiv in verschachtelten Strukturen', () => {
    const wert = {
      z: { b: [{ y: 1, x: 2 }], a: true },
      a: [3, 2, 1],
    };
    expect(canonicalJson(wert)).toBe('{"a":[3,2,1],"z":{"a":true,"b":[{"x":2,"y":1}]}}');
  });

  it('behält die Array-Reihenfolge bei (nur Schlüssel werden sortiert)', () => {
    expect(canonicalJson(['c', 'a', 'b'])).toBe('["c","a","b"]');
  });

  it('behandelt Unicode deterministisch (Code-Unit-Sortierung, keine Maskierung)', () => {
    // 'a' (0x61) < 'ä' (0xE4) < '€' (0x20AC in UTF-16: 0x20AC > 0xE4)
    expect(canonicalJson({ ä: 'ö', a: 'x', '€': '💶' })).toBe('{"a":"x","ä":"ö","€":"💶"}');
    expect(canonicalJson('Grüße 👋')).toBe('"Grüße 👋"');
  });

  it('serialisiert Primitive wie JSON', () => {
    expect(canonicalJson(null)).toBe('null');
    expect(canonicalJson(true)).toBe('true');
    expect(canonicalJson(false)).toBe('false');
    expect(canonicalJson(42.5)).toBe('42.5');
    expect(canonicalJson('mit "Anführungszeichen"\n')).toBe('"mit \\"Anführungszeichen\\"\\n"');
  });

  it('lässt Objekt-Einträge mit undefined aus (wie JSON.stringify)', () => {
    expect(canonicalJson({ a: 1, b: undefined })).toBe('{"a":1}');
  });

  it('ist unabhängig von der Einfüge-Reihenfolge der Schlüssel', () => {
    const a: Record<string, unknown> = {};
    a['x'] = 1;
    a['a'] = 2;
    const b: Record<string, unknown> = {};
    b['a'] = 2;
    b['x'] = 1;
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });

  it('lehnt nicht serialisierbare Werte mit deutscher Meldung ab', () => {
    expect(() => canonicalJson(Number.NaN)).toThrowError(/NaN und Infinity/);
    expect(() => canonicalJson(Number.POSITIVE_INFINITY)).toThrowError(/NaN und Infinity/);
    expect(() => canonicalJson(10n)).toThrowError(/BigInt/);
    expect(() => canonicalJson(undefined)).toThrowError(/undefined/);
    expect(() => canonicalJson(() => 1)).toThrowError(/Funktionen/);
    expect(() => canonicalJson(Symbol('s'))).toThrowError(/Symbole/);
    expect(() => canonicalJson([1, undefined, 2])).toThrowError(/Array-Element/);
    expect(() => canonicalJson(new Date())).toThrowError(/Klasseninstanzen/);
  });

  it('erkennt zirkuläre Referenzen', () => {
    const kreis: Record<string, unknown> = {};
    kreis['selbst'] = kreis;
    expect(() => canonicalJson(kreis)).toThrowError(/zirkuläre Referenz/);
  });

  it('erlaubt wiederholte (nicht zirkuläre) Verweise auf dasselbe Objekt', () => {
    const blatt = { x: 1 };
    expect(canonicalJson({ a: blatt, b: blatt })).toBe('{"a":{"x":1},"b":{"x":1}}');
  });
});
