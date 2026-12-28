/**
 * Tests für den Release-Signaturweg (scripts/sign-release.mjs +
 * scripts/verify-release.mjs).
 *
 * Geprüft wird der DOKUMENTIERTE offizielle Weg (Ed25519 über node:crypto,
 * zero-dep, offline) — mit einem DUMMY-Schlüssel im tmp (`--gen-key`), niemals
 * mit einem echten Release-Schlüssel:
 *
 *   1. Signieren erzeugt SHASUMS256.txt, SHASUMS256.txt.sig und
 *      release-pubkey.pem und gibt den Schlüssel-Fingerprint aus.
 *   2. Verifizieren eines unveränderten Ordners = GÜLTIG (Exit 0).
 *   3. Der Fingerprint-Abgleich schlägt bei falschem Wert fehl.
 *   4. Manipulation eines Artefakts wird erkannt (Checksummen-Abweichung).
 *   5. Manipulation von SHASUMS256.txt wird erkannt (Signatur ungültig).
 *
 * Die Skripte werden als echte Kindprozesse ausgeführt (inkl. Exit-Code),
 * analog zum SBOM-/Guard-Test.
 */

import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const HIER = dirname(fileURLToPath(import.meta.url));
const SIGN = resolve(HIER, '../../scripts/sign-release.mjs');
const VERIFY = resolve(HIER, '../../scripts/verify-release.mjs');

interface Lauf {
  code: number;
  stdout: string;
  stderr: string;
}

function laufe(skript: string, args: string[]): Lauf {
  const r = spawnSync(process.execPath, [skript, ...args], { encoding: 'utf8' });
  return { code: r.status ?? -1, stdout: r.stdout, stderr: r.stderr };
}

let tmp: string;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), 'auditwall-release-'));
  mkdirSync(join(tmp, 'sub'), { recursive: true });
  writeFileSync(join(tmp, 'auditwall-1.0.0.tgz'), 'beispiel-tarball\n');
  writeFileSync(join(tmp, 'sbom.cdx.json'), '{"bomFormat":"CycloneDX"}\n');
  writeFileSync(join(tmp, 'sub', 'notizen.txt'), 'verschachteltes artefakt\n');
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

function signiereMitDummy(): string {
  const s = laufe(SIGN, ['--assets', tmp, '--gen-key']);
  expect(s.code, s.stderr).toBe(0);
  const fp = /Schlüssel-Fingerprint: (sha256:[0-9a-f:]+)/.exec(s.stdout)?.[1];
  expect(fp, 'Fingerprint muss ausgegeben werden').toBeDefined();
  return fp as string;
}

describe('Release-Signaturweg (Ed25519, zero-dep)', () => {
  it('signiert mit Dummy-Schlüssel und erzeugt die drei Release-Assets', () => {
    signiereMitDummy();
    for (const datei of ['SHASUMS256.txt', 'SHASUMS256.txt.sig', 'release-pubkey.pem']) {
      expect(existsSync(join(tmp, datei)), datei).toBe(true);
    }
  });

  it('verifiziert einen unveränderten Release als GÜLTIG (Exit 0)', () => {
    signiereMitDummy();
    const v = laufe(VERIFY, ['--assets', tmp]);
    expect(v.code, v.stderr).toBe(0);
    expect(v.stdout).toContain('Signatur: gültig');
    expect(v.stdout).toContain('Ergebnis: GÜLTIG');
  });

  it('akzeptiert den erwarteten Fingerprint und lehnt einen falschen ab', () => {
    const fp = signiereMitDummy();
    const gut = laufe(VERIFY, ['--assets', tmp, '--expect-fingerprint', fp]);
    expect(gut.code, gut.stderr).toBe(0);
    expect(gut.stdout).toContain('stimmt mit dem erwarteten Wert überein');

    const schlecht = laufe(VERIFY, ['--assets', tmp, '--expect-fingerprint', 'sha256:00:11:22']);
    expect(schlecht.code).toBe(1);
    expect(schlecht.stderr).toContain('Fingerprint-ABWEICHUNG');
  });

  it('erkennt ein manipuliertes Artefakt (Checksummen-Abweichung, Exit 1)', () => {
    signiereMitDummy();
    appendFileSync(join(tmp, 'sbom.cdx.json'), 'HEIMLICH-GEAENDERT\n');
    const v = laufe(VERIFY, ['--assets', tmp]);
    expect(v.code).toBe(1);
    expect(v.stderr).toContain('sbom.cdx.json: ABWEICHUNG');
    expect(v.stderr).toContain('UNGÜLTIG');
  });

  it('erkennt eine manipulierte SHASUMS256.txt (Signatur ungültig, Exit 1)', () => {
    signiereMitDummy();
    appendFileSync(join(tmp, 'SHASUMS256.txt'), `${'0'.repeat(64)}  schummel.txt\n`);
    const v = laufe(VERIFY, ['--assets', tmp]);
    expect(v.code).toBe(1);
    expect(v.stderr).toContain('Signatur UNGÜLTIG');
  });

  it('scheitert ohne Schlüssel und ohne --gen-key (Aufruf-Fehler, Exit 2)', () => {
    const s = laufe(SIGN, ['--assets', tmp]);
    expect(s.code).toBe(2);
    expect(s.stderr).toContain('Kein Schlüssel');
  });
});
