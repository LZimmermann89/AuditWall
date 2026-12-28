/**
 * Die Setup-Skripte unter install/ laufen auf Rechnern, auf denen noch nichts von
 * AuditWall gebaut ist. Sie müssen sich deshalb überall einlesen lassen: Windows
 * PowerShell 5.1 liest eine .ps1 ohne BOM in der Codepage des Systems. Aus einem
 * Gedankenstrich wird dabei ein typografisches Anführungszeichen, das PowerShell als
 * Ende einer Zeichenkette versteht.
 */

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const INSTALL = resolve(dirname(fileURLToPath(import.meta.url)), '../../install');

/** Bytes, die in Windows-1252 für typografische Anführungszeichen stehen. */
const ANFUEHRUNGSZEICHEN_1252 = new Set([0x82, 0x84, 0x91, 0x92, 0x93, 0x94]);

describe('auditwall-setup.ps1', () => {
  const bytes = readFileSync(join(INSTALL, 'auditwall-setup.ps1'));

  it('beginnt mit einer BOM, damit Windows PowerShell 5.1 die Umlaute richtig liest', () => {
    expect([...bytes.subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
  });

  it('enthält auch ohne BOM gelesen kein Zeichen, das eine Zeichenkette beendet', () => {
    const zeilen: string[] = [];
    let zeile = 1;
    for (const byte of bytes.subarray(3)) {
      if (byte === 0x0a) zeile += 1;
      else if (ANFUEHRUNGSZEICHEN_1252.has(byte)) zeilen.push(`Zeile ${zeile}`);
    }
    expect(zeilen).toEqual([]);
  });
});

describe('auditwall-setup.cmd', () => {
  it('ist reines ASCII, weil cmd die Datei in der Codepage des Systems liest', () => {
    const bytes = readFileSync(join(INSTALL, 'auditwall-setup.cmd'));
    expect(bytes.every((byte) => byte < 0x80)).toBe(true);
  });
});

describe.skipIf(process.platform === 'win32')('auditwall-setup.sh', () => {
  it('zeigt mit --help genau den Kopf der Datei', () => {
    const lauf = spawnSync('sh', [join(INSTALL, 'auditwall-setup.sh'), '--help'], {
      encoding: 'utf8',
    });
    expect(lauf.status).toBe(0);
    expect(lauf.stdout.startsWith('AuditWall: Setup für Linux und macOS')).toBe(true);
    expect(lauf.stdout.trimEnd().split('\n').at(-1)).toMatch(/^Exit-Codes: /);
  });
});
