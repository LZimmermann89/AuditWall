import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';

import { crc32 } from './crc32.js';
import { MAX_ENTRIES, MAX_ENTRY_UNCOMPRESSED_BYTES, readZip, readZipToMap } from './zip-reader.js';
import { assertSichererArchivPfad, buildZip, type ZipEntryInput } from './zip-writer.js';

describe('buildZip / readZip: Round-Trip', () => {
  it('baut ein Archiv und liest es byte-/inhaltsstabil zurück', () => {
    const entries: ZipEntryInput[] = [
      { path: 'manifest.json', bytes: Buffer.from('{"a":1}', 'utf8') },
      { path: 'evidence/diffs/x.diff', bytes: Buffer.from('--- a\n+++ b\n', 'utf8') },
      { path: 'events.jsonl', bytes: Buffer.from('line1\nline2\n', 'utf8') },
    ];
    const zip = buildZip(entries);
    const map = readZipToMap(zip);
    expect(map.size).toBe(3);
    expect(map.get('manifest.json')?.toString('utf8')).toBe('{"a":1}');
    expect(map.get('evidence/diffs/x.diff')?.toString('utf8')).toBe('--- a\n+++ b\n');
    expect(map.get('events.jsonl')?.toString('utf8')).toBe('line1\nline2\n');
  });

  it('erhält Binärinhalte 1:1 (alle 256 Bytewerte)', () => {
    const bin = Buffer.alloc(256);
    for (let i = 0; i < 256; i += 1) bin[i] = i;
    const zip = buildZip([{ path: 'blob.bin', bytes: bin }]);
    const map = readZipToMap(zip);
    expect(Buffer.compare(map.get('blob.bin') as Buffer, bin)).toBe(0);
  });

  it('komprimiert gut komprimierbare Inhalte (DEFLATE) und liest sie korrekt', () => {
    const gross = Buffer.from('A'.repeat(100_000), 'utf8');
    const zip = buildZip([{ path: 'a.txt', bytes: gross }]);
    // Deutlich kleiner als die Rohdaten → DEFLATE wurde genutzt.
    expect(zip.length).toBeLessThan(gross.length / 2);
    const map = readZipToMap(zip);
    expect(Buffer.compare(map.get('a.txt') as Buffer, gross)).toBe(0);
  });

  it('ist deterministisch: zweimal bauen → identische Bytes', () => {
    const entries: ZipEntryInput[] = [
      { path: 'b.txt', bytes: Buffer.from('bbb', 'utf8') },
      { path: 'a.txt', bytes: Buffer.from('aaa', 'utf8') },
    ];
    const zip1 = buildZip(entries);
    const zip2 = buildZip([...entries].reverse());
    expect(Buffer.compare(zip1, zip2)).toBe(0);
  });

  it('leeres Archiv (0 Einträge) ist lesbar', () => {
    const zip = buildZip([]);
    expect(readZip(zip)).toEqual([]);
  });

  it('leere Datei (0 Byte) round-trippt', () => {
    const zip = buildZip([{ path: 'leer.txt', bytes: Buffer.alloc(0) }]);
    const map = readZipToMap(zip);
    expect(map.get('leer.txt')?.length).toBe(0);
  });

  it('weist doppelte Archiv-Pfade beim Bauen ab', () => {
    expect(() =>
      buildZip([
        { path: 'x', bytes: Buffer.from('1') },
        { path: 'x', bytes: Buffer.from('2') },
      ]),
    ).toThrow(/doppelter Archiv-Pfad/);
  });

  it('kann vom System-unzip gelesen werden (Interop, falls verfügbar)', () => {
    let unzipVerfuegbar = true;
    try {
      execFileSync('unzip', ['-v'], { stdio: 'ignore' });
    } catch {
      unzipVerfuegbar = false;
    }
    if (!unzipVerfuegbar) {
      return; // Umgebung ohne unzip — Interop-Test überspringen.
    }
    const dir = mkdtempSync(path.join(os.tmpdir(), 'auditwall-zip-interop-'));
    try {
      const zip = buildZip([
        { path: 'hallo.txt', bytes: Buffer.from('Hallo Welt', 'utf8') },
        { path: 'unter/tief.txt', bytes: Buffer.from('tief', 'utf8') },
      ]);
      const zipPfad = path.join(dir, 'test.zip');
      writeFileSync(zipPfad, zip);
      const ausgabe = execFileSync('unzip', ['-p', zipPfad, 'hallo.txt']).toString('utf8');
      expect(ausgabe).toBe('Hallo Welt');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Pfad-Hygiene (Zip-Slip): Writer und Reader', () => {
  const boese = ['../escape', 'a/../../escape', '/absolut', 'C:/windows', 'back\\slash', ''];
  it.each(boese)('assertSichererArchivPfad weist "%s" ab', (pfad) => {
    expect(() => assertSichererArchivPfad(pfad)).toThrow();
  });

  it('buildZip weist einen Zip-Slip-Pfad ab', () => {
    expect(() => buildZip([{ path: '../evil', bytes: Buffer.from('x') }])).toThrow(/Zip-Slip|\.\./);
  });

  it('readZip weist ein manipuliertes Archiv mit ".."-Pfad ab', () => {
    // Ein gültiges Archiv bauen und den Dateinamen im Central Directory zu
    // "../evil" umschreiben (gleiche Länge wie "safe.txt" = 7 Zeichen? nein) —
    // deshalb bauen wir ein Archiv mit passendem Namen und patchen beide Header.
    const zip = buildZip([{ path: 'aa/bb.t', bytes: Buffer.from('x', 'utf8') }]);
    const patched = Buffer.from(zip);
    const evil = Buffer.from('../evil', 'utf8'); // exakt 7 Zeichen wie "aa/bb.t"
    // Namen an ALLEN Vorkommen ersetzen (Local + Central Header).
    let idx = patched.indexOf(Buffer.from('aa/bb.t', 'utf8'));
    while (idx !== -1) {
      evil.copy(patched, idx);
      idx = patched.indexOf(Buffer.from('aa/bb.t', 'utf8'), idx + 1);
    }
    expect(() => readZip(patched)).toThrow(/Zip-Slip|\.\./);
  });
});

describe('Zip-Bomb-Schutz', () => {
  it('weist ein Archiv mit gelogener Größe (kleiner Komprimat, riesige Deklaration) ab', () => {
    // Ein DEFLATE-Eintrag, dessen uncompressedSize im Central Directory auf
    // knapp über die Eintragsgrenze gesetzt wird → Ablehnung schon vor Inflate.
    const zip = buildZip([{ path: 'a.txt', bytes: Buffer.from('A'.repeat(1000), 'utf8') }]);
    const patched = Buffer.from(zip);
    // Central Directory finden (Signatur 0x02014b50) und uncompressedSize (Offset +24) überschreiben.
    const sigCentral = 0x02014b50;
    let cdOffset = -1;
    for (let i = patched.length - 22; i >= 0; i -= 1) {
      if (patched.readUInt32LE(i) === sigCentral) {
        cdOffset = i;
        break;
      }
    }
    expect(cdOffset).toBeGreaterThanOrEqual(0);
    patched.writeUInt32LE(MAX_ENTRY_UNCOMPRESSED_BYTES + 1, cdOffset + 24);
    expect(() => readZip(patched)).toThrow(/Zip-Bomb|zu groß/);
  });

  it('weist einen DEFLATE-Eintrag mit gelogener (zu kleiner) Größe ab', () => {
    // Backstop gegen einen lügenden Header: Der Reader entpackt mit
    // maxOutputLength = MAX_ENTRY_UNCOMPRESSED_BYTES und vergleicht die
    // tatsächliche Länge mit der Deklaration. Wir deflaten 5 Byte, behaupten
    // im Header aber 4 → das Dekomprimat weicht ab → Ablehnung.
    const inhalt = Buffer.from('hello', 'utf8'); // 5 Byte
    const komprimiert = deflateRawSync(inhalt);
    const name = Buffer.from('h', 'utf8');
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(8, 8); // DEFLATE
    local.writeUInt32LE(crc32(inhalt), 14);
    local.writeUInt32LE(komprimiert.length, 18);
    local.writeUInt32LE(4, 22); // gelogene uncompressedSize (tatsächlich 5)
    local.writeUInt16LE(name.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(crc32(inhalt), 16);
    central.writeUInt32LE(komprimiert.length, 20);
    central.writeUInt32LE(4, 24); // gelogene uncompressedSize
    central.writeUInt16LE(name.length, 28);
    const localBlock = Buffer.concat([local, name, komprimiert]);
    central.writeUInt32LE(0, 42);
    const centralBlock = Buffer.concat([central, name]);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(1, 8);
    eocd.writeUInt16LE(1, 10);
    eocd.writeUInt32LE(centralBlock.length, 12);
    eocd.writeUInt32LE(localBlock.length, 16);
    const archiv = Buffer.concat([localBlock, centralBlock, eocd]);
    expect(() => readZip(archiv)).toThrow(/weicht von der angegebenen Größe ab/);
  });

  it('dokumentierte Grenzwerte sind gesetzt', () => {
    expect(MAX_ENTRIES).toBeGreaterThan(0);
    expect(MAX_ENTRY_UNCOMPRESSED_BYTES).toBeGreaterThan(0);
  });
});

describe('kaputte Archive', () => {
  it('weist ein Archiv ohne EOCD ab', () => {
    expect(() => readZip(Buffer.from('kein zip', 'utf8'))).toThrow(
      /End-Of-Central-Directory|kürzer/,
    );
  });

  it('weist ein Archiv mit Central-Directory-Offset außerhalb des Puffers ab', () => {
    const zip = buildZip([{ path: 'a', bytes: Buffer.from('x') }]);
    const patched = Buffer.from(zip);
    // EOCD-Signatur suchen und centralOffset (Offset +16) auf einen Unsinnswert setzen.
    for (let i = patched.length - 22; i >= 0; i -= 1) {
      if (patched.readUInt32LE(i) === 0x06054b50) {
        patched.writeUInt32LE(0x7fffffff, i + 16);
        break;
      }
    }
    expect(() => readZip(patched)).toThrow(/außerhalb|kaputte/);
  });

  it('weist einen manipulierten Eintrag (CRC-Fehler) ab', () => {
    const zip = buildZip([{ path: 'a.txt', bytes: Buffer.from('original', 'utf8') }]);
    const patched = Buffer.from(zip);
    // Ein Datenbyte kippen (STORE, da klein) — CRC passt dann nicht mehr.
    const idx = patched.indexOf(Buffer.from('original', 'utf8'));
    expect(idx).toBeGreaterThanOrEqual(0);
    patched[idx] = patched[idx] === 0x6f ? 0x70 : 0x6f;
    expect(() => readZip(patched)).toThrow(/CRC-32|verändert/);
  });

  it('bleibt linear bei vielen kleinen Einträgen (großes Archiv)', () => {
    const entries: ZipEntryInput[] = [];
    for (let i = 0; i < 3000; i += 1) {
      entries.push({ path: `evidence/diffs/e${i}.diff`, bytes: Buffer.from(`diff ${i}`, 'utf8') });
    }
    const start = Date.now();
    const zip = buildZip(entries);
    const map = readZipToMap(zip);
    expect(Date.now() - start).toBeLessThan(5000);
    expect(map.size).toBe(3000);
  });
});

describe('Local/Central-Ambiguität (Kreuzprüfung des Local File Headers)', () => {
  it('weist ein Archiv ab, dessen Local-Header-CRC vom Central Directory abweicht', () => {
    const zip = buildZip([{ path: 'a.txt', bytes: Buffer.from('inhalt', 'utf8') }]);
    const patched = Buffer.from(zip);
    // Local File Header beginnt bei Offset 0; CRC liegt bei +14 → kippen.
    expect(patched.readUInt32LE(0)).toBe(0x04034b50);
    patched.writeUInt32LE((patched.readUInt32LE(14) ^ 0xffffffff) >>> 0, 14);
    expect(() => readZip(patched)).toThrow(/Local File Header.*Central|inkonsistent/);
  });

  it('weist ein Archiv ab, dessen Local-Dateiname vom Central-Namen abweicht', () => {
    const zip = buildZip([{ path: 'abcdefg', bytes: Buffer.from('x', 'utf8') }]);
    const patched = Buffer.from(zip);
    // Nur den Local-Namen (direkt nach dem 30-Byte-Header) verändern.
    Buffer.from('zbcdefg', 'utf8').copy(patched, 30);
    expect(() => readZip(patched)).toThrow(/Local-Dateiname|Ambiguität/);
  });
});
