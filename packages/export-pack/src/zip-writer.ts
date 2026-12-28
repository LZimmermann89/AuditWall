/**
 * Eigener, deterministischer ZIP-Writer (zero-dep, Node-Bordmittel).
 *
 * Erzeugt aus einer Liste {pfadImArchiv, bytes} ein ZIP-Archiv mit korrekten
 * Local File Headern, Central Directory und End-Of-Central-Directory-Record.
 * Kompression je Eintrag: `zlib.deflateRawSync` (Methode DEFLATE = 8) ODER
 * STORE (0) — es wird die KLEINERE Variante gewählt. Größen sind vorab
 * bekannt, deshalb KEIN Data Descriptor.
 *
 * Determinismus (für „zweimal bauen → gleiche Bytes"):
 *   - feste Zeitstempel (1980-01-01 00:00:00, der ZIP-Epoch-Beginn) — KEIN
 *     Date.now(),
 *   - Einträge werden nach Archiv-Pfad (UTF-8-Bytefolge) sortiert,
 *   - keine Extra-Felder, kein Archiv-Kommentar.
 *
 * Pfad-Hygiene: Archiv-Pfade nutzen immer den '/'-Trenner, dürfen weder
 * absolut sein noch '..'-Glieder oder Backslashes enthalten (Zip-Slip-Schutz
 * bereits beim Schreiben). Deckungsgleich mit den Prüfungen des Readers.
 */

import { deflateRawSync } from 'node:zlib';

import { crc32 } from './crc32.js';

/** Ein zu packender Eintrag: Archiv-Pfad + Rohbytes. */
export interface ZipEntryInput {
  /** Pfad im Archiv, immer mit '/'-Trenner, relativ, ohne '..'. */
  path: string;
  /** Unkomprimierter Inhalt. */
  bytes: Uint8Array;
}

/** ZIP-Signaturen (Little-Endian, als 32-Bit-Zahlen). */
const SIG_LOCAL = 0x04034b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_EOCD = 0x06054b50;

/** DOS-Datum 1980-01-01 (Jahr 0 seit 1980, Monat 1, Tag 1) und Zeit 00:00:00. */
const DOS_DATE = (0 << 9) | (1 << 5) | 1; // = 0x21
const DOS_TIME = 0;

/** Kompressionsmethoden. */
const METHOD_STORE = 0;
const METHOD_DEFLATE = 8;

/** Steuerzeichen (0x00–0x1F sowie 0x7F) sind in Archiv-Pfaden nicht erlaubt. */
const STEUERZEICHEN = /[\x00-\x1f\x7f]/;

/**
 * Prüft einen Archiv-Pfad auf Zip-Slip-Merkmale (absolut, '..', Backslash,
 * Laufwerksbuchstabe, Steuerzeichen, leer). Wirft bei Verstoß — schon der
 * Writer darf niemals einen gefährlichen Pfad in ein Archiv schreiben.
 */
export function assertSichererArchivPfad(pfad: string): void {
  if (pfad === '') {
    throw new Error('ZIP: leerer Archiv-Pfad ist nicht erlaubt.');
  }
  if (pfad.length > 4096) {
    throw new Error(`ZIP: Archiv-Pfad ist zu lang (${pfad.length} Zeichen, Grenze 4096).`);
  }
  if (pfad.includes('\\')) {
    throw new Error(`ZIP: Archiv-Pfad enthält einen Backslash: "${pfad}" (nur '/' erlaubt).`);
  }
  if (pfad.startsWith('/')) {
    throw new Error(`ZIP: absoluter Archiv-Pfad ist nicht erlaubt: "${pfad}".`);
  }
  if (/^[A-Za-z]:/.test(pfad)) {
    throw new Error(`ZIP: Archiv-Pfad mit Laufwerksbuchstaben ist nicht erlaubt: "${pfad}".`);
  }
  if (STEUERZEICHEN.test(pfad)) {
    throw new Error(`ZIP: Archiv-Pfad enthält Steuerzeichen: "${pfad}".`);
  }
  for (const glied of pfad.split('/')) {
    if (glied === '..') {
      throw new Error(`ZIP: Archiv-Pfad enthält ein '..'-Glied: "${pfad}" (Zip-Slip).`);
    }
  }
}

interface PreparedEntry {
  pathBytes: Buffer;
  method: number;
  crc: number;
  compressed: Buffer;
  uncompressedSize: number;
  localHeaderOffset: number;
}

/**
 * Baut ein deterministisches ZIP-Archiv aus `entries`. Doppelte Archiv-Pfade
 * werden abgewiesen (ein Empfänger könnte sonst je nach Reader eine andere
 * Datei sehen). Liefert das fertige Archiv als Buffer.
 */
export function buildZip(entries: readonly ZipEntryInput[]): Buffer {
  // Deterministische Reihenfolge: nach Archiv-Pfad (UTF-8-Bytefolge) sortieren.
  const sortiert = [...entries].sort((a, b) =>
    Buffer.compare(Buffer.from(a.path, 'utf8'), Buffer.from(b.path, 'utf8')),
  );

  const gesehen = new Set<string>();
  const vorbereitet: PreparedEntry[] = [];
  const localChunks: Buffer[] = [];
  let offset = 0;

  for (const eintrag of sortiert) {
    assertSichererArchivPfad(eintrag.path);
    if (gesehen.has(eintrag.path)) {
      throw new Error(`ZIP: doppelter Archiv-Pfad "${eintrag.path}".`);
    }
    gesehen.add(eintrag.path);

    const roh = Buffer.from(eintrag.bytes);
    const crc = crc32(roh);
    const deflated = deflateRawSync(roh);
    // STORE nehmen, wenn DEFLATE nicht kleiner ist (kleinere/inkompressible Daten).
    const nutzeDeflate = deflated.length < roh.length;
    const method = nutzeDeflate ? METHOD_DEFLATE : METHOD_STORE;
    const compressed = nutzeDeflate ? deflated : roh;
    const pathBytes = Buffer.from(eintrag.path, 'utf8');

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(SIG_LOCAL, 0);
    localHeader.writeUInt16LE(20, 4); // version needed to extract (2.0)
    localHeader.writeUInt16LE(0, 6); // general purpose bit flag
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(DOS_TIME, 10);
    localHeader.writeUInt16LE(DOS_DATE, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(roh.length, 22);
    localHeader.writeUInt16LE(pathBytes.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra field length

    localChunks.push(localHeader, pathBytes, compressed);
    vorbereitet.push({
      pathBytes,
      method,
      crc,
      compressed,
      uncompressedSize: roh.length,
      localHeaderOffset: offset,
    });
    offset += localHeader.length + pathBytes.length + compressed.length;
  }

  const centralChunks: Buffer[] = [];
  let centralSize = 0;
  for (const e of vorbereitet) {
    const central = Buffer.alloc(46);
    central.writeUInt32LE(SIG_CENTRAL, 0);
    central.writeUInt16LE(20, 4); // version made by (2.0, MS-DOS)
    central.writeUInt16LE(20, 6); // version needed to extract
    central.writeUInt16LE(0, 8); // general purpose bit flag
    central.writeUInt16LE(e.method, 10);
    central.writeUInt16LE(DOS_TIME, 12);
    central.writeUInt16LE(DOS_DATE, 14);
    central.writeUInt32LE(e.crc, 16);
    central.writeUInt32LE(e.compressed.length, 20);
    central.writeUInt32LE(e.uncompressedSize, 24);
    central.writeUInt16LE(e.pathBytes.length, 28);
    central.writeUInt16LE(0, 30); // extra field length
    central.writeUInt16LE(0, 32); // file comment length
    central.writeUInt16LE(0, 34); // disk number start
    central.writeUInt16LE(0, 36); // internal file attributes
    central.writeUInt32LE(0, 38); // external file attributes
    central.writeUInt32LE(e.localHeaderOffset, 42);

    centralChunks.push(central, e.pathBytes);
    centralSize += central.length + e.pathBytes.length;
  }
  const centralOffset = offset;

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(SIG_EOCD, 0);
  eocd.writeUInt16LE(0, 4); // number of this disk
  eocd.writeUInt16LE(0, 6); // disk with central directory
  eocd.writeUInt16LE(vorbereitet.length, 8); // entries on this disk
  eocd.writeUInt16LE(vorbereitet.length, 10); // total entries
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(centralOffset, 16);
  eocd.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([...localChunks, ...centralChunks, eocd]);
}
