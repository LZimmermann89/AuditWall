/**
 * Tests für scripts/verify-checksums.mjs (SHA-256, sha256sum-Format).
 *
 * Deckt ab: Erzeugen (`generate --dir`), erfolgreiches Prüfen (`check`, Exit 0),
 * Erkennen einer Manipulation (Exit 1), Erkennen einer fehlenden Datei (Exit 1)
 * und Determinismus (bytegleiche Summen-Datei bei zwei Läufen). Das Skript wird
 * als echter Kindprozess ausgeführt (inkl. Exit-Code).
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const SKRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '../../scripts/verify-checksums.mjs',
);

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'auditwall-sums-'));
  mkdirSync(join(dir, 'sub'), { recursive: true });
  writeFileSync(join(dir, 'a.txt'), 'hallo\n');
  writeFileSync(join(dir, 'sub', 'b.txt'), 'welt\n');
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function fuehreAus(argv: string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [SKRIPT, ...argv], { encoding: 'utf8' });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

describe('verify-checksums.mjs', () => {
  it('generate --dir erzeugt eine SHASUMS256.txt im sha256sum-Format', () => {
    const r = fuehreAus(['generate', '--dir', dir]);
    expect(r.status).toBe(0);
    const inhalt = readFileSync(join(dir, 'SHASUMS256.txt'), 'utf8');
    // Zwei Einträge, POSIX-Pfade, 64-hex-Hash + zwei Leerzeichen + Pfad.
    expect(inhalt).toMatch(/^[0-9a-f]{64} {2}a\.txt$/m);
    expect(inhalt).toMatch(/^[0-9a-f]{64} {2}sub\/b\.txt$/m);
    // Die Summen-Datei selbst darf nicht enthalten sein.
    expect(inhalt).not.toContain('SHASUMS256.txt');
  });

  it('check bestätigt unveränderte Dateien mit Exit 0', () => {
    fuehreAus(['generate', '--dir', dir]);
    const r = fuehreAus(['check', '--file', join(dir, 'SHASUMS256.txt')]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('Checksummen OK');
  });

  it('check meldet eine Manipulation mit Exit 1', () => {
    fuehreAus(['generate', '--dir', dir]);
    writeFileSync(join(dir, 'a.txt'), 'manipuliert\n');
    const r = fuehreAus(['check', '--file', join(dir, 'SHASUMS256.txt')]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('ABWEICHUNG');
  });

  it('check meldet eine fehlende Datei mit Exit 1', () => {
    fuehreAus(['generate', '--dir', dir]);
    rmSync(join(dir, 'sub', 'b.txt'));
    const r = fuehreAus(['check', '--file', join(dir, 'SHASUMS256.txt')]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('FEHLT');
  });

  it('ist deterministisch: zwei Läufe erzeugen bytegleiche Summen', () => {
    fuehreAus(['generate', '--dir', dir, '--out', join(dir, 's1.txt')]);
    fuehreAus(['generate', '--dir', dir, '--out', join(dir, 's2.txt')]);
    // s1.txt enthält s2.txt noch nicht und umgekehrt — daher nur die stabilen
    // Nutzdaten-Zeilen (a.txt, sub/b.txt) vergleichen.
    const kern = (t: string) =>
      t
        .split('\n')
        .filter((z) => /\ba\.txt$|\bb\.txt$/.test(z))
        .sort();
    const s1 = kern(readFileSync(join(dir, 's1.txt'), 'utf8'));
    const s2 = kern(readFileSync(join(dir, 's2.txt'), 'utf8'));
    expect(s1).toEqual(s2);
    expect(s1.length).toBe(2);
  });

  it('lehnt einen unbekannten Modus mit Exit 2 ab', () => {
    const r = fuehreAus(['bogus']);
    expect(r.status).toBe(2);
  });
});
