/**
 * Eine Version für alles: Wurzel, Pakete, Lockfile und Änderungshistorie nennen
 * dieselbe Nummer. Sonst zeigen CLI, App und Akten verschiedene Fassungen.
 */

import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function lies(datei: string): string {
  return readFileSync(path.join(REPO, datei), 'utf8');
}

function version(datei: string): string {
  return (JSON.parse(lies(datei)) as { version: string }).version;
}

const AKTUELL = version('package.json');
const PAKETE = readdirSync(path.join(REPO, 'packages')).filter((name) => !name.startsWith('.'));

describe('Version', () => {
  it.each(PAKETE)('packages/%s trägt die Version der Wurzel', (name) => {
    expect(version(`packages/${name}/package.json`)).toBe(AKTUELL);
  });

  it('das Lockfile nennt sie für Wurzel und Pakete', () => {
    const lock = JSON.parse(lies('package-lock.json')) as {
      version: string;
      packages: Record<string, { version?: string }>;
    };
    expect(lock.version).toBe(AKTUELL);
    expect(lock.packages['']?.version).toBe(AKTUELL);
    for (const name of PAKETE) {
      expect(lock.packages[`packages/${name}`]?.version, name).toBe(AKTUELL);
    }
  });

  it('die Änderungshistorie führt sie als jüngste Version', () => {
    const juengste = /^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})$/m.exec(lies('CHANGELOG.md'));
    expect(juengste?.[1]).toBe(AKTUELL);
  });
});
