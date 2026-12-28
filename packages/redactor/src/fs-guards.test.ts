/**
 * Angriffstests für den Pfad-Containment-Schutz des Redactors:
 * Ein vorab platzierter Symlink darf Schreibzugriffe (Redaktionsbericht,
 * Vault-Blob) NICHT aus dem Session-Ordner herauslenken.
 */

import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { writeDateiSicher } from './fs-guards.js';
import { writeRedactionReport } from './report.js';
import { encryptRaw, writeVaultBlob } from './vault.js';

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'auditwall-redactor-guard-'));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('writeDateiSicher (Redactor-Pfad-Containment)', () => {
  it('weist einen Symlink ab und lässt die Zieldatei unberührt', () => {
    const zielPfad = path.join(dir, 'angreifer-ziel.txt');
    writeFileSync(zielPfad, 'unbeteiligt\n', 'utf8');
    const linkPfad = path.join(dir, 'bericht.md');
    symlinkSync(zielPfad, linkPfad);

    expect(() => writeDateiSicher(linkPfad, 'NEUER INHALT')).toThrow(/Pfad-Containment/);
    expect(readFileSync(zielPfad, 'utf8')).toBe('unbeteiligt\n');
  });

  it('schreibt reguläre Dateien normal (truncierend)', () => {
    const pfad = path.join(dir, 'normal.txt');
    writeDateiSicher(pfad, 'A');
    writeDateiSicher(pfad, 'B');
    expect(readFileSync(pfad, 'utf8')).toBe('B');
  });
});

describe('writeRedactionReport: Symlink-Schutz', () => {
  it('Angriffstest: redaction-reports-Zieldatei als Symlink → Abbruch, Zieldatei unberührt', () => {
    const sessionDir = path.join(dir, 'session');
    const reportsDir = path.join(sessionDir, 'evidence', 'redaction-reports');
    mkdirSync(reportsDir, { recursive: true });

    const zielPfad = path.join(dir, 'angreifer-report.txt');
    writeFileSync(zielPfad, 'unbeteiligt\n', 'utf8');
    symlinkSync(zielPfad, path.join(reportsDir, 'bericht.md'));

    expect(() =>
      writeRedactionReport(
        sessionDir,
        [
          {
            event_id: 'evt_x',
            pattern_id: 'aws-access-key',
            severity: 'high',
            location: '$.tool.response',
            timestamp: '2026-07-05T14:32:10.000Z',
          },
        ],
        'bericht.md',
      ),
    ).toThrow(/Pfad-Containment/);
    expect(readFileSync(zielPfad, 'utf8')).toBe('unbeteiligt\n');
  });
});

describe('writeVaultBlob: Symlink-Schutz', () => {
  it('Angriffstest: Vault-Zieldatei als Symlink → Abbruch, Zieldatei unberührt', () => {
    const sessionDir = path.join(dir, 'session');
    const vaultDir = path.join(sessionDir, 'evidence', 'snapshots', 'raw-vault');
    mkdirSync(vaultDir, { recursive: true });

    const zielPfad = path.join(dir, 'angreifer-vault.txt');
    writeFileSync(zielPfad, 'unbeteiligt\n', 'utf8');
    symlinkSync(zielPfad, path.join(vaultDir, 'evt_v.vault.json'));

    const blob = encryptRaw('geheimer rohwert', 'passphrase-1234');
    expect(() => writeVaultBlob(sessionDir, 'evt_v', blob)).toThrow(/Pfad-Containment/);
    expect(readFileSync(zielPfad, 'utf8')).toBe('unbeteiligt\n');
  });
});
