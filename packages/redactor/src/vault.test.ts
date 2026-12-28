import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import {
  RAW_VAULT_SUBDIR,
  SCRYPT_COST,
  SCRYPT_MAX_COST,
  SCRYPT_MIN_COST,
  VAULT_VERSION,
  decryptRaw,
  decryptRawText,
  encryptRaw,
  isAllowedScryptCost,
  isVaultBlob,
  rawVaultPath,
  readVaultBlob,
  writeVaultBlob,
} from './vault.js';

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const tempDirs: string[] = [];

function makeSessionDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'auditwall-vault-test-'));
  tempDirs.push(dir);
  return dir;
}

afterAll(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('vault: encryptRaw / decryptRaw', () => {
  const passphrase = 'korrekte-passphrase';

  it('Roundtrip: verschlüsselt und entschlüsselt Rohdaten (inkl. Umlauten)', () => {
    const data = 'Rohdaten mit Umlauten äöüß und Secret AKIAIOSFODNN7EXAMPLE';
    const blob = encryptRaw(data, passphrase);
    expect(decryptRawText(blob, passphrase)).toBe(data);
    expect(decryptRaw(blob, passphrase).toString('utf8')).toBe(data);
  });

  it('erzeugt das dokumentierte Blob-Format (Version, scrypt, base64-Felder)', () => {
    const blob = encryptRaw('daten', passphrase);
    expect(blob.version).toBe(VAULT_VERSION);
    expect(blob.kdf).toBe('scrypt');
    expect(blob.cost).toBe(SCRYPT_COST);
    expect(SCRYPT_COST).toBe(2 ** 15);
    expect(blob.salt).toMatch(BASE64);
    expect(blob.iv).toMatch(BASE64);
    expect(blob.authTag).toMatch(BASE64);
    expect(blob.ciphertext).toMatch(BASE64);
  });

  it('Klartext taucht im Blob nicht auf; Salt/IV sind pro Aufruf zufällig', () => {
    const secret = 'sehrGeheimerRohwert123';
    const blobA = encryptRaw(secret, passphrase);
    const blobB = encryptRaw(secret, passphrase);
    expect(JSON.stringify(blobA)).not.toContain(secret);
    expect(blobA.salt).not.toBe(blobB.salt);
    expect(blobA.iv).not.toBe(blobB.iv);
    expect(blobA.ciphertext).not.toBe(blobB.ciphertext);
  });

  it('akzeptiert auch Binärdaten (Uint8Array)', () => {
    const bytes = new Uint8Array([0, 1, 2, 253, 254, 255]);
    const blob = encryptRaw(bytes, passphrase);
    expect(Array.from(decryptRaw(blob, passphrase))).toEqual(Array.from(bytes));
  });

  it('wirft bei falscher Passphrase eine deutsche Fehlermeldung', () => {
    const blob = encryptRaw('daten', passphrase);
    expect(() => decryptRaw(blob, 'falsche-passphrase')).toThrow(
      /Passphrase falsch oder Vault-Daten beschädigt/,
    );
  });

  it('erkennt manipulierte Ciphertexte (GCM-Authentifizierung)', () => {
    const blob = encryptRaw('daten', passphrase);
    const bytes = Buffer.from(blob.ciphertext, 'base64');
    if (bytes.length > 0) {
      bytes[0] = (bytes[0] ?? 0) ^ 0xff;
    }
    const manipuliert = { ...blob, ciphertext: bytes.toString('base64') };
    expect(() => decryptRaw(manipuliert, passphrase)).toThrow(/beschädigt/);
  });

  it('lehnt leere Passphrasen ab', () => {
    expect(() => encryptRaw('daten', '')).toThrow(/leere Passphrase/);
  });

  it('lehnt strukturell ungültige Blobs ab', () => {
    expect(isVaultBlob(null)).toBe(false);
    expect(isVaultBlob({ version: 1 })).toBe(false);
    expect(isVaultBlob(encryptRaw('x', passphrase))).toBe(true);
    expect(() =>
      decryptRaw({ version: 99 } as unknown as ReturnType<typeof encryptRaw>, passphrase),
    ).toThrow(/Ungültiger Vault-Blob/);
  });

  it('Angriffstest DoS: präparierter cost-Parameter wird VOR scrypt abgelehnt (deutsche Fehlermeldung)', () => {
    const blob = encryptRaw('daten', passphrase);
    // Ein Angreifer manipuliert die Vault-Datei: cost = 2^30 würde ohne
    // Deckelung eine riesige Speicheranforderung/minutenlange Rechenzeit
    // erzwingen. Die Ablehnung muss sofort erfolgen (kein scrypt-Aufruf).
    const start = Date.now();
    expect(() => decryptRaw({ ...blob, cost: 2 ** 30 }, passphrase)).toThrow(
      /Kostenparameter .* nicht zulässig/,
    );
    expect(Date.now() - start).toBeLessThan(1000);
    // Keine Zweierpotenz → ebenfalls abgelehnt (scrypt-Anforderung).
    expect(() => decryptRaw({ ...blob, cost: 12345 }, passphrase)).toThrow(/Zweierpotenzen/);
    // Unterhalb der Untergrenze (zu schwach) → abgelehnt.
    expect(() => decryptRaw({ ...blob, cost: 2 ** 10 }, passphrase)).toThrow(/nicht zulässig/);
  });

  it('isAllowedScryptCost: nur Zweierpotenzen in [2^14, 2^20]', () => {
    expect(isAllowedScryptCost(SCRYPT_MIN_COST)).toBe(true);
    expect(isAllowedScryptCost(SCRYPT_COST)).toBe(true);
    expect(isAllowedScryptCost(SCRYPT_MAX_COST)).toBe(true);
    expect(isAllowedScryptCost(SCRYPT_MIN_COST / 2)).toBe(false);
    expect(isAllowedScryptCost(SCRYPT_MAX_COST * 2)).toBe(false);
    expect(isAllowedScryptCost(SCRYPT_COST + 1)).toBe(false);
    expect(isAllowedScryptCost('32768')).toBe(false);
  });
});

describe('vault: Datei-Helpers (evidence/snapshots/raw-vault/)', () => {
  const passphrase = 'datei-passphrase';

  it('legt Blobs unter evidence/snapshots/raw-vault/ mit Rechten 0600 ab', () => {
    const sessionDir = makeSessionDir();
    const blob = encryptRaw('rohdaten', passphrase);
    const filePath = writeVaultBlob(sessionDir, 'evt_01ARZ3NDEKTSV4RRFFQ69G5FAV', blob);

    expect(filePath).toBe(
      path.join(sessionDir, RAW_VAULT_SUBDIR, 'evt_01ARZ3NDEKTSV4RRFFQ69G5FAV.vault.json'),
    );
    expect(filePath).toContain(path.join('evidence', 'snapshots', 'raw-vault'));
    expect(statSync(filePath).mode & 0o777).toBe(0o600);
    expect(statSync(path.dirname(filePath)).mode & 0o777).toBe(0o700);

    const roundtrip = readVaultBlob(filePath);
    expect(decryptRawText(roundtrip, passphrase)).toBe('rohdaten');
  });

  it('schreibt gültiges, menschenlesbares JSON', () => {
    const sessionDir = makeSessionDir();
    const filePath = writeVaultBlob(sessionDir, 'evt_test', encryptRaw('x', passphrase));
    const parsed: unknown = JSON.parse(readFileSync(filePath, 'utf8'));
    expect(isVaultBlob(parsed)).toBe(true);
  });

  it('verweigert Event-IDs mit Pfad-Zeichen (kein Path Traversal)', () => {
    const sessionDir = makeSessionDir();
    const blob = encryptRaw('x', passphrase);
    expect(() => writeVaultBlob(sessionDir, '../boese', blob)).toThrow(/Ungültige Event-ID/);
    expect(() => rawVaultPath(sessionDir, 'a/b')).toThrow(/Ungültige Event-ID/);
    expect(() => rawVaultPath(sessionDir, '')).toThrow(/Ungültige Event-ID/);
  });

  it('meldet fehlende oder defekte Vault-Dateien verständlich', () => {
    const sessionDir = makeSessionDir();
    expect(() => readVaultBlob(path.join(sessionDir, 'fehlt.vault.json'))).toThrow(
      /konnte nicht gelesen werden/,
    );
  });
});
