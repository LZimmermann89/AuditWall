/**
 * Eigener, gehärteter ZIP-Reader (zero-dep, Node-Bordmittel).
 *
 * Liest das End-Of-Central-Directory (EOCD), iteriert das Central Directory
 * und entpackt jeden Eintrag (STORE oder DEFLATE via `inflateRawSync`) IN DEN
 * SPEICHER — es wird NICHTS auf die Platte geschrieben. Das ist der zentrale
 * Zip-Slip-Schutz: ein Archiv-Pfad wird niemals zum Schreiben eines Dateipfads
 * benutzt.
 *
 * Härtung (alle Grenzen dokumentiert und getestet):
 *   - Zip-Slip: Pfade mit '..'-Glied, absolut, Laufwerksbuchstabe, Backslash
 *     oder Steuerzeichen → Fehler (identisch zum Writer).
 *   - Zip-Bomb: Gesamt-Dekomprimatgröße ({@link MAX_TOTAL_UNCOMPRESSED_BYTES}),
 *     Größe je Eintrag ({@link MAX_ENTRY_UNCOMPRESSED_BYTES}) und Eintragszahl
 *     ({@link MAX_ENTRIES}) sind hart gedeckelt; `inflateRawSync` läuft mit
 *     `maxOutputLength`, sodass auch ein gelogener Größen-Header nicht beliebig
 *     expandieren kann.
 *   - Fehlerhafte Offsets/Größen: jeder Zugriff wird gegen die Pufferlänge
 *     geprüft; CRC-32 jedes Eintrags wird gegen das Central Directory
 *     nachgerechnet.
 *
 * Alle Schleifen sind index-basiert und linear (kein ReDoS, kein O(n²)).
 */

import { inflateRawSync } from 'node:zlib';

import { crc32 } from './crc32.js';
import { assertSichererArchivPfad } from './zip-writer.js';

/** Maximale Anzahl Einträge in einem akzeptierten Archiv. */
export const MAX_ENTRIES = 100_000;

/** Maximale Dekomprimatgröße je Eintrag (256 MiB). */
export const MAX_ENTRY_UNCOMPRESSED_BYTES = 256 * 1024 * 1024;

/** Maximale Gesamt-Dekomprimatgröße über alle Einträge (512 MiB). */
export const MAX_TOTAL_UNCOMPRESSED_BYTES = 512 * 1024 * 1024;

const SIG_LOCAL = 0x04034b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_EOCD = 0x06054b50;

const METHOD_STORE = 0;
const METHOD_DEFLATE = 8;

const EOCD_MIN_SIZE = 22;
/** ZIP-Kommentar darf bis 0xFFFF Byte lang sein → so weit muss zurückgesucht werden. */
const EOCD_MAX_SCAN = EOCD_MIN_SIZE + 0xffff;

/** Ein entpackter Eintrag (Inhalt liegt vollständig im Speicher). */
export interface ZipEntry {
  path: string;
  bytes: Buffer;
}

function findEocd(buf: Buffer): number {
  if (buf.length < EOCD_MIN_SIZE) {
    throw new Error('ZIP: Archiv ist kürzer als ein End-Of-Central-Directory-Record.');
  }
  const untergrenze = Math.max(0, buf.length - EOCD_MAX_SCAN);
  for (let i = buf.length - EOCD_MIN_SIZE; i >= untergrenze; i -= 1) {
    if (buf.readUInt32LE(i) === SIG_EOCD) {
      // Kommentarlänge muss exakt bis zum Pufferende reichen (sonst falscher Fund).
      const kommentarLen = buf.readUInt16LE(i + 20);
      if (i + EOCD_MIN_SIZE + kommentarLen === buf.length) {
        return i;
      }
    }
  }
  throw new Error('ZIP: kein gültiges End-Of-Central-Directory-Record gefunden (kaputtes Archiv).');
}

/**
 * Entpackt ein ZIP-Archiv vollständig in den Speicher und liefert die Einträge.
 * Wirft bei jeder Auffälligkeit (Zip-Slip, Zip-Bomb, kaputte Offsets, CRC-
 * Fehler) einen deutschen Fehler — es wird nie etwas auf die Platte geschrieben.
 */
export function readZip(input: Uint8Array): ZipEntry[] {
  const buf = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  const eocd = findEocd(buf);

  const total = buf.readUInt16LE(eocd + 10);
  const centralSize = buf.readUInt32LE(eocd + 12);
  const centralOffset = buf.readUInt32LE(eocd + 16);

  if (total > MAX_ENTRIES) {
    throw new Error(`ZIP: zu viele Einträge (${total} > Grenze ${MAX_ENTRIES}): Zip-Bomb-Schutz.`);
  }
  if (centralOffset + centralSize > buf.length) {
    throw new Error('ZIP: Central Directory liegt außerhalb des Archivs (kaputte Offsets).');
  }

  const eintraege: ZipEntry[] = [];
  const gesehen = new Set<string>();
  let laufzeiger = centralOffset;
  let gesamtDekomprimat = 0;

  for (let n = 0; n < total; n += 1) {
    if (laufzeiger + 46 > centralOffset + centralSize) {
      throw new Error('ZIP: Central-Directory-Eintrag ragt über das Verzeichnis hinaus.');
    }
    if (buf.readUInt32LE(laufzeiger) !== SIG_CENTRAL) {
      throw new Error(`ZIP: ungültige Central-Directory-Signatur bei Eintrag ${n + 1}.`);
    }
    const method = buf.readUInt16LE(laufzeiger + 10);
    const crcErwartet = buf.readUInt32LE(laufzeiger + 16);
    const compressedSize = buf.readUInt32LE(laufzeiger + 20);
    const uncompressedSize = buf.readUInt32LE(laufzeiger + 24);
    const nameLen = buf.readUInt16LE(laufzeiger + 28);
    const extraLen = buf.readUInt16LE(laufzeiger + 30);
    const commentLen = buf.readUInt16LE(laufzeiger + 32);
    const localOffset = buf.readUInt32LE(laufzeiger + 42);

    const nameStart = laufzeiger + 46;
    if (nameStart + nameLen > centralOffset + centralSize) {
      throw new Error('ZIP: Dateiname ragt über das Central Directory hinaus (kaputte Größe).');
    }
    const pfad = buf.toString('utf8', nameStart, nameStart + nameLen);
    // Zip-Slip: identische Pfadprüfung wie beim Writer.
    assertSichererArchivPfad(pfad);
    if (gesehen.has(pfad)) {
      throw new Error(`ZIP: doppelter Archiv-Pfad "${pfad}".`);
    }
    gesehen.add(pfad);

    if (uncompressedSize > MAX_ENTRY_UNCOMPRESSED_BYTES) {
      throw new Error(
        `ZIP: Eintrag "${pfad}" ist zu groß (${uncompressedSize} Byte > Grenze ` +
          `${MAX_ENTRY_UNCOMPRESSED_BYTES}): Zip-Bomb-Schutz.`,
      );
    }
    gesamtDekomprimat += uncompressedSize;
    if (gesamtDekomprimat > MAX_TOTAL_UNCOMPRESSED_BYTES) {
      throw new Error(
        `ZIP: Gesamt-Dekomprimatgröße überschreitet die Grenze ` +
          `${MAX_TOTAL_UNCOMPRESSED_BYTES} Byte: Zip-Bomb-Schutz.`,
      );
    }

    // Local File Header zur Bestimmung des Datenbeginns lesen.
    if (localOffset + 30 > buf.length) {
      throw new Error(`ZIP: Local-Header-Offset von "${pfad}" liegt außerhalb des Archivs.`);
    }
    if (buf.readUInt32LE(localOffset) !== SIG_LOCAL) {
      throw new Error(`ZIP: ungültige Local-Header-Signatur für "${pfad}" (kaputter Offset).`);
    }
    const localFlags = buf.readUInt16LE(localOffset + 6);
    const localMethod = buf.readUInt16LE(localOffset + 8);
    const localCrc = buf.readUInt32LE(localOffset + 14);
    const localCompressedSize = buf.readUInt32LE(localOffset + 18);
    const localUncompressedSize = buf.readUInt32LE(localOffset + 22);
    const localNameLen = buf.readUInt16LE(localOffset + 26);
    const localExtraLen = buf.readUInt16LE(localOffset + 28);
    // Local File Header GEGEN das Central Directory kreuzprüfen: schließt die
    // klassische ZIP-Ambiguität (Local ≠ Central), über die ein Angreifer sonst
    // je nach Reader eine andere Datei/Prüfsumme unterschieben könnte. Damit ist
    // jede Änderung an den (redundanten) Local-Header-Feldern erkennbar.
    // Ausnahme: Data-Descriptor (Flag-Bit 3) — dann stehen crc/Größen erst
    // hinter den Daten; unser Writer nutzt das NIE, ein solches Pack wird
    // abgelehnt.
    if ((localFlags & 0x0008) !== 0) {
      throw new Error(
        `ZIP: Eintrag "${pfad}" nutzt einen Data-Descriptor (Flag-Bit 3), nicht unterstützt.`,
      );
    }
    if (localNameLen !== Buffer.byteLength(pfad, 'utf8')) {
      throw new Error(`ZIP: Local/Central-Dateiname von "${pfad}" haben abweichende Länge.`);
    }
    const localName = buf.toString('utf8', localOffset + 30, localOffset + 30 + localNameLen);
    if (localName !== pfad) {
      throw new Error(
        `ZIP: Local-Dateiname "${localName}" weicht vom Central-Directory-Namen "${pfad}" ab ` +
          '(Local/Central-Ambiguität).',
      );
    }
    if (
      localMethod !== method ||
      localCrc !== crcErwartet ||
      localCompressedSize !== compressedSize ||
      localUncompressedSize !== uncompressedSize
    ) {
      throw new Error(
        `ZIP: Local File Header von "${pfad}" weicht vom Central Directory ab ` +
          '(Methode/CRC/Größen inkonsistent: manipuliert).',
      );
    }
    const datenStart = localOffset + 30 + localNameLen + localExtraLen;
    if (datenStart + compressedSize > buf.length) {
      throw new Error(`ZIP: Nutzdaten von "${pfad}" ragen über das Archiv hinaus (kaputte Größe).`);
    }
    const compressed = buf.subarray(datenStart, datenStart + compressedSize);

    let daten: Buffer;
    if (method === METHOD_STORE) {
      if (compressedSize !== uncompressedSize) {
        throw new Error(
          `ZIP: STORE-Eintrag "${pfad}" hat abweichende Größen ` +
            `(komprimiert ${compressedSize}, unkomprimiert ${uncompressedSize}).`,
        );
      }
      daten = Buffer.from(compressed);
    } else if (method === METHOD_DEFLATE) {
      // maxOutputLength deckelt die Ausgabe hart — schützt vor gelogenen Größen.
      daten = inflateRawSync(compressed, {
        maxOutputLength: MAX_ENTRY_UNCOMPRESSED_BYTES,
      });
      if (daten.length !== uncompressedSize) {
        throw new Error(
          `ZIP: Dekomprimat von "${pfad}" weicht von der angegebenen Größe ab ` +
            `(erwartet ${uncompressedSize}, erhalten ${daten.length}).`,
        );
      }
    } else {
      throw new Error(`ZIP: Eintrag "${pfad}" nutzt eine nicht unterstützte Methode ${method}.`);
    }

    const crcTatsaechlich = crc32(daten);
    if (crcTatsaechlich !== crcErwartet) {
      throw new Error(
        `ZIP: CRC-32-Prüfsumme von "${pfad}" stimmt nicht ` +
          `(erwartet 0x${crcErwartet.toString(16)}, berechnet 0x${crcTatsaechlich.toString(16)}): ` +
          'Inhalt wurde verändert.',
      );
    }

    eintraege.push({ path: pfad, bytes: daten });
    laufzeiger = nameStart + nameLen + extraLen + commentLen;
  }

  return eintraege;
}

/** Bequemer Zugriff: entpackt das Archiv in eine Map Archiv-Pfad → Bytes. */
export function readZipToMap(input: Uint8Array): Map<string, Buffer> {
  const map = new Map<string, Buffer>();
  for (const eintrag of readZip(input)) {
    map.set(eintrag.path, eintrag.bytes);
  }
  return map;
}
