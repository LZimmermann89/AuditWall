/**
 * Rohdaten-Vault für Redaktionsmodus 3 (Vollbeleg).
 *
 * Rohdaten werden ausschließlich lokal und ausschließlich verschlüsselt
 * abgelegt: AES-256-GCM, Schlüsselableitung per scrypt (N = 2^15) aus einer
 * lokalen Passphrase. Es findet keinerlei Netzwerkkommunikation statt.
 *
 * Ablageort innerhalb eines Session-Ordners:
 * `evidence/snapshots/raw-vault/<event-id>.vault.json`
 */

import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { writeDateiSicher } from './fs-guards.js';

/** Aktuelle Version des Vault-Blob-Formats. */
export const VAULT_VERSION = 1;

/** scrypt-Kostenparameter N (2^15). */
export const SCRYPT_COST = 2 ** 15;

/**
 * Erlaubter Bereich für den scrypt-Kostenparameter beim ENTSCHLÜSSELN.
 * Der Wert stammt aus der (potenziell manipulierten) Vault-Datei und wird
 * deshalb VOR dem Aufruf von scrypt hart begrenzt: nur Zweierpotenzen
 * zwischen 2^14 und 2^20. Ohne diese Deckelung könnte eine präparierte
 * `*.vault.json` (z. B. cost = 2^30) eine riesige Speicheranforderung und
 * minutenlange Rechenzeit erzwingen (lokaler DoS).
 */
export const SCRYPT_MIN_COST = 2 ** 14;

/** Obergrenze des erlaubten scrypt-Kostenparameters (siehe {@link SCRYPT_MIN_COST}). */
export const SCRYPT_MAX_COST = 2 ** 20;

const SCRYPT_BLOCK_SIZE = 8;
const SCRYPT_PARALLELIZATION = 1;
// scrypt benötigt ca. 128 * N * r Byte; Node begrenzt per maxmem (Default 32 MiB).
const SCRYPT_MAXMEM = 128 * SCRYPT_COST * SCRYPT_BLOCK_SIZE * 2;
const KEY_LENGTH = 32; // AES-256
const IV_LENGTH = 12; // GCM-Standard
const SALT_LENGTH = 16;

/**
 * Ist `cost` ein zulässiger scrypt-Kostenparameter?
 * Zweierpotenz (scrypt-Anforderung) im Bereich [2^14, 2^20].
 */
export function isAllowedScryptCost(cost: unknown): cost is number {
  return (
    typeof cost === 'number' &&
    Number.isInteger(cost) &&
    cost >= SCRYPT_MIN_COST &&
    cost <= SCRYPT_MAX_COST &&
    (cost & (cost - 1)) === 0
  );
}

/**
 * Unterordner für Vault-Dateien innerhalb eines Session-Ordners.
 *
 * KONTRAKT für den Export: Der Audit-Pack-Export
 * packt `evidence/` — dieser Unterordner (`evidence/snapshots/raw-vault/`)
 * MUSS beim redigierten Standard-Export explizit AUSGESCHLOSSEN werden und
 * darf nur beim ausdrücklich bestätigten Rohdaten-Export mitgenommen werden.
 * Sonst würden die verschlüsselten Rohdaten-Blobs standardmäßig das Gerät
 * verlassen (Offline-Brute-Force-Risiko gegen die lokale Passphrase).
 */
export const RAW_VAULT_SUBDIR = path.join('evidence', 'snapshots', 'raw-vault');

/**
 * Verschlüsselter Rohdaten-Blob. Alle Binärfelder sind base64-kodiert.
 * `kdf`/`cost` dokumentieren die Schlüsselableitung, damit der Blob auch
 * bei künftigen Parameter-Änderungen entschlüsselbar bleibt.
 */
export interface VaultBlob {
  version: number;
  kdf: 'scrypt';
  cost: number;
  salt: string;
  iv: string;
  authTag: string;
  ciphertext: string;
}

function deriveKey(passphrase: string, salt: Buffer): Buffer {
  return scryptSync(passphrase, salt, KEY_LENGTH, {
    N: SCRYPT_COST,
    r: SCRYPT_BLOCK_SIZE,
    p: SCRYPT_PARALLELIZATION,
    maxmem: SCRYPT_MAXMEM,
  });
}

/**
 * Verschlüsselt Rohdaten mit AES-256-GCM.
 * Der Schlüssel wird per scrypt (N = 2^15, zufälliges Salt) aus der
 * Passphrase abgeleitet.
 */
export function encryptRaw(data: string | Uint8Array, passphrase: string): VaultBlob {
  if (passphrase.length === 0) {
    throw new Error('Eine leere Passphrase ist für den Rohdaten-Vault nicht zulässig.');
  }
  const salt = randomBytes(SALT_LENGTH);
  const iv = randomBytes(IV_LENGTH);
  const key = deriveKey(passphrase, salt);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const plaintext = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    version: VAULT_VERSION,
    kdf: 'scrypt',
    cost: SCRYPT_COST,
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

/**
 * Entschlüsselt einen Vault-Blob.
 * Bei falscher Passphrase oder manipulierten Daten schlägt die
 * GCM-Authentifizierung fehl → deutsche Fehlermeldung.
 */
export function decryptRaw(blob: VaultBlob, passphrase: string): Buffer {
  assertVaultBlob(blob);
  const salt = Buffer.from(blob.salt, 'base64');
  const iv = Buffer.from(blob.iv, 'base64');
  // blob.cost ist durch assertVaultBlob auf [2^14, 2^20] begrenzt; maxmem
  // ist damit hart gedeckelt und kann nicht aus einer manipulierten Datei
  // beliebig aufgebläht werden.
  const key = scryptSync(passphrase, salt, KEY_LENGTH, {
    N: blob.cost,
    r: SCRYPT_BLOCK_SIZE,
    p: SCRYPT_PARALLELIZATION,
    maxmem: 128 * Math.min(blob.cost, SCRYPT_MAX_COST) * SCRYPT_BLOCK_SIZE * 2,
  });
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(Buffer.from(blob.authTag, 'base64'));
  try {
    return Buffer.concat([
      decipher.update(Buffer.from(blob.ciphertext, 'base64')),
      decipher.final(),
    ]);
  } catch {
    throw new Error(
      'Entschlüsselung fehlgeschlagen: Passphrase falsch oder Vault-Daten beschädigt.',
    );
  }
}

/** Entschlüsselt einen Vault-Blob und liefert den Inhalt als UTF-8-Text. */
export function decryptRawText(blob: VaultBlob, passphrase: string): string {
  return decryptRaw(blob, passphrase).toString('utf8');
}

/** Strukturelle Prüfung eines Vault-Blobs (ohne externe Abhängigkeiten). */
export function isVaultBlob(value: unknown): value is VaultBlob {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const blob = value as Record<string, unknown>;
  return (
    blob['version'] === VAULT_VERSION &&
    blob['kdf'] === 'scrypt' &&
    // DoS-Schutz: cost stammt aus der (potenziell manipulierten) Datei und
    // wird VOR jedem scrypt-Aufruf auf [2^14, 2^20] (Zweierpotenz) begrenzt.
    isAllowedScryptCost(blob['cost']) &&
    typeof blob['salt'] === 'string' &&
    typeof blob['iv'] === 'string' &&
    typeof blob['authTag'] === 'string' &&
    typeof blob['ciphertext'] === 'string'
  );
}

function assertVaultBlob(value: unknown): asserts value is VaultBlob {
  if (typeof value === 'object' && value !== null) {
    const cost = (value as Record<string, unknown>)['cost'];
    if (cost !== undefined && !isAllowedScryptCost(cost)) {
      throw new Error(
        `Ungültiger Vault-Blob: scrypt-Kostenparameter ${String(cost)} ist nicht zulässig. ` +
          `Erlaubt sind nur Zweierpotenzen zwischen ${SCRYPT_MIN_COST} (2^14) und ` +
          `${SCRYPT_MAX_COST} (2^20): Schutz vor präparierten Vault-Dateien (lokaler DoS).`,
      );
    }
  }
  if (!isVaultBlob(value)) {
    throw new Error(
      'Ungültiger Vault-Blob: erwartet wird das Format ' +
        '{version, kdf, cost, salt, iv, authTag, ciphertext} (base64-kodiert).',
    );
  }
}

const EVENT_ID_PATTERN = /^[A-Za-z0-9_-]+$/;

/** Pfad der Vault-Datei eines Events innerhalb eines Session-Ordners. */
export function rawVaultPath(sessionDir: string, eventId: string): string {
  if (!EVENT_ID_PATTERN.test(eventId)) {
    throw new Error(
      `Ungültige Event-ID für den Vault-Dateinamen: "${eventId}". ` +
        'Erlaubt sind nur Buchstaben, Ziffern, "-" und "_".',
    );
  }
  return path.join(sessionDir, RAW_VAULT_SUBDIR, `${eventId}.vault.json`);
}

/**
 * Legt einen Vault-Blob unter `evidence/snapshots/raw-vault/` ab.
 * Die Datei erhält restriktive Rechte (0600). Liefert den absoluten Pfad.
 */
export function writeVaultBlob(sessionDir: string, eventId: string, blob: VaultBlob): string {
  assertVaultBlob(blob);
  const filePath = rawVaultPath(sessionDir, eventId);
  mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  writeDateiSicher(filePath, `${JSON.stringify(blob, null, 2)}\n`);
  chmodSync(filePath, 0o600);
  return filePath;
}

/** Liest und validiert einen Vault-Blob von der Festplatte. */
export function readVaultBlob(filePath: string): VaultBlob {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(filePath, 'utf8'));
  } catch (error) {
    throw new Error(
      `Vault-Datei konnte nicht gelesen werden: ${filePath} (${(error as Error).message})`,
    );
  }
  assertVaultBlob(parsed);
  return parsed;
}
