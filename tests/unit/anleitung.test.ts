/**
 * Was die Anleitungen zum Ausführen nennen, gibt es: npm-Skripte, Befehle von
 * AuditWall und Dateien, auf die ein Verweis zeigt.
 */

import { existsSync, globSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import { commandHelp } from '../../packages/cli/src/help.js';

const WURZEL = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const lies = (datei: string): string => readFileSync(path.join(WURZEL, datei), 'utf8');

const ANLEITUNGEN = globSync(['README.md', 'docs/*.md', 'packages/cli/README.md'], { cwd: WURZEL });

/** Alles, was in einer Anleitung als Code ausgezeichnet ist, je Zeile. */
function code(text: string): string[] {
  const bloecke = [...text.matchAll(/^\s*```(?:bash|sh)\n([^]*?)^\s*```/gm)].map((m) => m[1] ?? '');
  const spannen = [...text.replace(/^\s*```[^]*?^\s*```/gm, '').matchAll(/`([^`]+)`/g)].map((m) =>
    (m[1] ?? '').replace(/\s+/g, ' '),
  );
  return [...bloecke.flatMap((block) => block.split('\n')), ...spannen];
}

/** Skripte aus Beispielen, die im Projekt des Nutzers liegen. */
const FREMDE_SKRIPTE = ['deploy'];

describe.each(ANLEITUNGEN)('%s', (datei) => {
  const text = lies(datei);

  it('nennt nur vorhandene npm-Skripte', () => {
    const { scripts } = JSON.parse(lies('package.json')) as { scripts: Record<string, string> };
    const genannt = code(text).flatMap((zeile) =>
      [...zeile.matchAll(/npm run (?:-s )?([a-z][\w:-]*)/g)].map((m) => m[1] ?? ''),
    );
    const bekannt = [...Object.keys(scripts), ...FREMDE_SKRIPTE];
    expect(genannt.filter((name) => !bekannt.includes(name))).toEqual([]);
  });

  it('nennt nur vorhandene Befehle von AuditWall', () => {
    const genannt = code(text).flatMap((zeile) =>
      [...zeile.matchAll(/(?:^|[|&;(] *)auditwall ([a-z][\w-]*)/g)].map((m) => m[1] ?? ''),
    );
    for (const befehl of genannt) expect(() => commandHelp(befehl)).not.toThrow();
  });

  it('verweist nur auf vorhandene Dateien', () => {
    const ziele = [...text.matchAll(/\]\(([^)#\s]+)(?:#[^)]*)?\)/g)]
      .map((m) => m[1] ?? '')
      .filter((ziel) => !/^[a-z]+:/.test(ziel));
    const fehlend = ziele.filter(
      (ziel) => !existsSync(path.join(WURZEL, path.dirname(datei), ziel)),
    );
    expect(fehlend).toEqual([]);
  });
});

describe('Schnellstart', () => {
  const schnellstart = /^## Schnellstart\n([^]*?)^## /m.exec(lies('README.md'))?.[1] ?? '';

  it('richtet den Befehl ein, bevor er ihn zum ersten Mal nennt', () => {
    const zeilen = code(schnellstart);
    const einrichten = zeilen.findIndex((zeile) =>
      zeile.startsWith('npm install -g ./packages/cli'),
    );
    const erster = zeilen.findIndex((zeile) => zeile.startsWith('auditwall '));
    expect(einrichten).toBeGreaterThan(-1);
    expect(erster).toBeGreaterThan(einrichten);
  });
});
