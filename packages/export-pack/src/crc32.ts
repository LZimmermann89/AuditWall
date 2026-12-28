/**
 * CRC-32 (IEEE 802.3, Polynom 0xEDB88320) — die von ZIP verlangte Prüfsumme.
 *
 * Eine eigene, tabellen-basierte Implementierung mit Node-Bordmitteln
 * (keine Runtime-Dependency). Die Berechnung ist linear in der
 * Eingabelänge (ein Byte-Durchlauf mit Tabellen-Lookup) — kein O(n²), kein
 * ReDoS. Gegen bekannte Prüfvektoren getestet (siehe crc32.test.ts):
 *   crc32("")                 = 0x00000000
 *   crc32("123456789")        = 0xCBF43926
 *   crc32("The quick brown fox jumps over the lazy dog") = 0x414FA339
 */

/** Vorberechnete CRC-32-Tabelle (256 Einträge, Polynom 0xEDB88320). */
const CRC_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) === 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

/**
 * Berechnet die CRC-32-Prüfsumme über `data` und liefert sie als
 * vorzeichenlose 32-Bit-Zahl (0 … 0xFFFFFFFF).
 */
export function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i += 1) {
    const byte = data[i] as number;
    const index = (crc ^ byte) & 0xff;
    crc = ((crc >>> 8) ^ (CRC_TABLE[index] as number)) >>> 0;
  }
  return (crc ^ 0xffffffff) >>> 0;
}
