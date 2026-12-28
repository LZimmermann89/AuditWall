/**
 * Tests für den SBOM-Generator (scripts/generate-sbom.mjs).
 *
 * Geprüft werden: CycloneDX-1.5-Pflichtfelder, eine Komponentenzahl > 0
 * (transitive Pakete aus dem echten Lockfile), stabile Struktur (purl,
 * Lizenz-Mapping) und — zentral für einen belastbaren Beleg — der
 * DETERMINISMUS (zwei Läufe erzeugen bytegleiche Ausgabe und denselben
 * SBOM-Hash).
 *
 * Das Skript wird als echter Kindprozess ausgeführt (inkl. Exit-Code und
 * Datei-Ausgabe), analog zum Test des Free-Forever-Guards.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const HIER = dirname(fileURLToPath(import.meta.url));
const SKRIPT = resolve(HIER, '../../scripts/generate-sbom.mjs');
const LOCKFILE = resolve(HIER, '../../package-lock.json');

let tmp: string;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), 'auditwall-sbom-'));
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

interface LaufErgebnis {
  status: number | null;
  hash: string;
  outPfad: string;
  text: string;
  doc: Record<string, unknown>;
}

function generiere(dateiname = 'sbom.cdx.json'): LaufErgebnis {
  const outPfad = join(tmp, dateiname);
  const r = spawnSync(
    process.execPath,
    [SKRIPT, '--lockfile', LOCKFILE, '--out', outPfad, '--print-hash'],
    { encoding: 'utf8' },
  );
  expect(r.status, r.stderr).toBe(0);
  const text = readFileSync(outPfad, 'utf8');
  return {
    status: r.status,
    hash: r.stdout.trim(),
    outPfad,
    text,
    doc: JSON.parse(text) as Record<string, unknown>,
  };
}

describe('generate-sbom.mjs: CycloneDX 1.5', () => {
  it('erzeugt die CycloneDX-Pflichtfelder', () => {
    const { doc } = generiere();
    expect(doc.bomFormat).toBe('CycloneDX');
    expect(doc.specVersion).toBe('1.5');
    expect(doc.version).toBe(1);
    const metadata = doc.metadata as Record<string, unknown>;
    const komponente = metadata.component as Record<string, unknown>;
    expect(komponente.type).toBe('application');
    expect(typeof komponente.name).toBe('string');
    expect(typeof komponente.version).toBe('string');
  });

  it('enthält eine positive Komponentenzahl inkl. transitiver Pakete', () => {
    const { doc } = generiere();
    const components = doc.components as Array<Record<string, unknown>>;
    expect(Array.isArray(components)).toBe(true);
    expect(components.length).toBeGreaterThan(0);
    // Deutlich mehr als die wenigen direkten Dependencies → transitive erfasst.
    expect(components.length).toBeGreaterThan(50);
    for (const c of components) {
      expect(c.type).toBe('library');
      expect(typeof c.name).toBe('string');
      expect(typeof c.version).toBe('string');
      expect(String(c.purl)).toMatch(/^pkg:npm\//);
    }
  });

  it('erfasst Lizenzen, soweit im Lockfile ermittelbar', () => {
    const { doc } = generiere();
    const components = doc.components as Array<Record<string, unknown>>;
    const mitLizenz = components.filter((c) => Array.isArray(c.licenses));
    expect(mitLizenz.length).toBeGreaterThan(0);
  });

  it('sortiert Komponenten stabil (name, dann version)', () => {
    const { doc } = generiere();
    const components = doc.components as Array<{ name: string; version: string }>;
    const sortiert = [...components].sort((a, b) =>
      a.name !== b.name ? (a.name < b.name ? -1 : 1) : a.version < b.version ? -1 : 1,
    );
    expect(components).toEqual(sortiert);
  });

  it('ist deterministisch: zwei Läufe ⇒ bytegleich + gleicher Hash', () => {
    const a = generiere('a.json');
    const b = generiere('b.json');
    expect(a.text).toBe(b.text);
    expect(a.hash).toBe(b.hash);
    expect(a.hash).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it('enthält keinen Zeitstempel (Determinismus-Garantie)', () => {
    const { text } = generiere();
    expect(text).not.toContain('timestamp');
  });

  it('hält alle bom-ref/purl BOM-weit eindeutig (auch bei doppelter name+version)', () => {
    // Lockfile mit demselben Paket (name+version) an zwei node_modules-Pfaden —
    // real bei blockiertem npm-Hoisting. Ohne Deduplizierung entstünden zwei
    // Komponenten mit identischer bom-ref (CycloneDX-1.5-Verstoß).
    const dupLock = join(tmp, 'dup-lock.json');
    writeFileSync(
      dupLock,
      JSON.stringify({
        name: 'root',
        version: '1.0.0',
        lockfileVersion: 3,
        packages: {
          '': { name: 'root', version: '1.0.0' },
          'node_modules/a': { version: '1.0.0', license: 'MIT' },
          // Zweite Einbettung desselben Pakets ohne Lizenzangabe: die Lizenz
          // muss aus der Dublette übernommen werden.
          'node_modules/b/node_modules/a': { version: '1.0.0' },
        },
      }),
    );
    const outPfad = join(tmp, 'dup-sbom.json');
    const r = spawnSync(
      process.execPath,
      [SKRIPT, '--lockfile', dupLock, '--out', outPfad, '--quiet'],
      { encoding: 'utf8' },
    );
    expect(r.status, r.stderr).toBe(0);
    const doc = JSON.parse(readFileSync(outPfad, 'utf8')) as {
      metadata: { component: { 'bom-ref': string } };
      components: Array<{ 'bom-ref': string; purl: string; licenses?: unknown }>;
    };

    // Genau eine Komponente für a@1.0.0 — dedupliziert.
    expect(doc.components).toHaveLength(1);
    expect(doc.components[0].purl).toBe('pkg:npm/a@1.0.0');
    // Lizenz aus der Dublette übernommen.
    expect(Array.isArray(doc.components[0].licenses)).toBe(true);

    // BOM-weite Eindeutigkeit aller bom-ref UND aller purl (inkl.
    // metadata.component).
    const bomRefs = [doc.metadata.component['bom-ref'], ...doc.components.map((c) => c['bom-ref'])];
    expect(new Set(bomRefs).size).toBe(bomRefs.length);
    const purls = doc.components.map((c) => c.purl);
    expect(new Set(purls).size).toBe(purls.length);
  });
});
