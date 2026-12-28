/**
 * Mini-ULID-Implementierung ohne externe Abhängigkeiten (nur `node:crypto`).
 *
 * Eine ULID besteht aus 26 Zeichen Crockford-Base32:
 *   - 10 Zeichen: 48-Bit-Zeitstempel (Millisekunden seit Unix-Epoche)
 *   - 16 Zeichen: 80 Bit Zufall
 *
 * Monotonie innerhalb eines Prozesses: Werden mehrere ULIDs in derselben
 * Millisekunde erzeugt (oder springt die Systemuhr zurück), wird der
 * Zufallsanteil der vorherigen ULID um 1 erhöht, statt neu gewürfelt.
 * Dadurch sind ULIDs — und damit Event-IDs — innerhalb eines Prozesses
 * strikt aufsteigend sortierbar.
 */

import { randomBytes } from 'node:crypto';

/** Crockford-Base32-Alphabet (ohne I, L, O, U). */
const ENCODING = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

const TIME_LENGTH = 10;
const RANDOM_LENGTH = 16;
const MAX_TIME = 2 ** 48 - 1;
const MAX_RANDOM = (1n << 80n) - 1n;

let lastTimestamp = -1;
let lastRandom = 0n;

function encodeTime(timestamp: number): string {
  if (!Number.isInteger(timestamp) || timestamp < 0 || timestamp > MAX_TIME) {
    throw new Error(
      'ULID: Zeitstempel liegt außerhalb des gültigen Bereichs (0 bis 2^48-1 Millisekunden).',
    );
  }
  const chars = new Array<string>(TIME_LENGTH);
  let value = timestamp;
  for (let i = TIME_LENGTH - 1; i >= 0; i -= 1) {
    chars[i] = ENCODING.charAt(value % 32);
    value = Math.floor(value / 32);
  }
  return chars.join('');
}

function encodeRandom(random: bigint): string {
  const chars = new Array<string>(RANDOM_LENGTH);
  let value = random;
  for (let i = RANDOM_LENGTH - 1; i >= 0; i -= 1) {
    chars[i] = ENCODING.charAt(Number(value & 31n));
    value >>= 5n;
  }
  return chars.join('');
}

function freshRandom(): bigint {
  const bytes = randomBytes(10);
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte);
  }
  return value;
}

/**
 * Erzeugt eine neue ULID. `now` ist nur für Tests gedacht (Default: `Date.now()`).
 * Innerhalb eines Prozesses sind aufeinanderfolgende Aufrufe strikt monoton.
 */
export function ulid(now: number = Date.now()): string {
  if (!Number.isInteger(now) || now < 0 || now > MAX_TIME) {
    // Vor jeder Zustandsänderung prüfen, damit ein ungültiger Aufruf die
    // Monotonie-Zustände nicht beschädigt.
    throw new Error(
      'ULID: Zeitstempel liegt außerhalb des gültigen Bereichs (0 bis 2^48-1 Millisekunden).',
    );
  }
  let timestamp = now;
  if (timestamp <= lastTimestamp) {
    // Gleiche Millisekunde oder rückwärts springende Uhr: monoton bleiben.
    timestamp = lastTimestamp;
    if (lastRandom >= MAX_RANDOM) {
      // Extrem unwahrscheinlicher Überlauf des 80-Bit-Zufallsanteils:
      // eine Millisekunde weiterzählen, damit die Sortierung erhalten bleibt.
      timestamp += 1;
      lastRandom = freshRandom();
    } else {
      lastRandom += 1n;
    }
  } else {
    lastRandom = freshRandom();
  }
  lastTimestamp = timestamp;
  return encodeTime(timestamp) + encodeRandom(lastRandom);
}

/** Erzeugt eine neue Event-ID im Format `evt_<ULID>`. */
export function newEventId(): string {
  return `evt_${ulid()}`;
}
