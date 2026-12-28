import { describe, expect, it } from 'vitest';

import { crc32 } from './crc32.js';

describe('crc32: bekannte Prüfvektoren (IEEE 802.3, 0xEDB88320)', () => {
  it('crc32("") = 0x00000000', () => {
    expect(crc32(Buffer.from('', 'utf8'))).toBe(0x00000000);
  });

  it('crc32("123456789") = 0xCBF43926', () => {
    expect(crc32(Buffer.from('123456789', 'utf8'))).toBe(0xcbf43926);
  });

  it('crc32("The quick brown fox jumps over the lazy dog") = 0x414FA339', () => {
    expect(crc32(Buffer.from('The quick brown fox jumps over the lazy dog', 'utf8'))).toBe(
      0x414fa339,
    );
  });

  it('crc32("a") = 0xE8B7BE43', () => {
    expect(crc32(Buffer.from('a', 'utf8'))).toBe(0xe8b7be43);
  });

  it('liefert stets eine vorzeichenlose 32-Bit-Zahl', () => {
    // 0xFF-Bytefolge erzeugt gesetzte Hochbits — darf nie negativ werden.
    const wert = crc32(Buffer.from([0xff, 0xff, 0xff, 0xff]));
    expect(wert).toBeGreaterThanOrEqual(0);
    expect(wert).toBeLessThanOrEqual(0xffffffff);
  });

  it('ist deterministisch', () => {
    const daten = Buffer.from('auditwall', 'utf8');
    expect(crc32(daten)).toBe(crc32(daten));
  });

  it('bleibt linear auch bei langen Eingaben (kein O(n²))', () => {
    const gross = Buffer.alloc(2_000_000, 0x5a);
    const start = Date.now();
    const wert = crc32(gross);
    expect(Date.now() - start).toBeLessThan(2000);
    expect(wert).toBeGreaterThanOrEqual(0);
  });
});
