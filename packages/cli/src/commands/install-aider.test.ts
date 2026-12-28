/**
 * Tests für `auditwall install aider` / `auditwall uninstall aider`:
 *   - Neuinstallation (Scope-Wahl --user/--project) schreibt den verwalteten Block,
 *   - analytics: false ist belegt (Aiders Remote-Analytics bleibt AUS),
 *   - Idempotenz, Merge (fremde Zeilen bleiben), rückstandsfreie Deinstallation,
 *   - Erfassungsgrad-Hinweis in der Ausgabe,
 *   - Routing-Fehler bei unbekanntem Ziel nennt aider.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { isAuditWallAiderInstalled } from '@auditwall/aider-adapter';

import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from '../testing/helpers.js';

let t: TestCtx;
let home: string;

beforeEach(() => {
  t = makeTestCtx();
  home = path.join(t.root, 'home');
  t.ctx.env['HOME'] = home;
});

afterEach(() => {
  t.cleanup();
});

function userConfigPath(): string {
  return path.join(home, '.aider.conf.yml');
}

function readConfig(pfad: string): string {
  return readFileSync(pfad, 'utf8');
}

describe('install aider: Neuinstallation (User-Scope)', () => {
  it('legt .aider.conf.yml an und schaltet Aiders Remote-Analytics aus (analytics: false)', async () => {
    expect(await run(t, ['install', 'aider', '--user'])).toBe(0);
    const out = stdoutText(t);
    expect(out).toContain('User-Scope');
    expect(out).toContain(userConfigPath());
    // Ehrlicher Hinweis: Aider hat keinen Command-Hook, nur Metadaten-Beacons.
    expect(out).toContain('KEINEN Command-Hook');
    expect(out).toContain('import-aider');

    const conf = readConfig(userConfigPath());
    // analytics: false ist explizit belegt.
    expect(conf).toContain('analytics: false');
    expect(conf).toContain('analytics-log:');
    expect(conf).toContain('llm-history-file:');
    expect(isAuditWallAiderInstalled(conf)).toBe(true);
  });

  it('ist idempotent: zweiter Aufruf ändert nichts', async () => {
    await run(t, ['install', 'aider', '--user']);
    const ersteVersion = readConfig(userConfigPath());
    t.stdoutLines.length = 0;
    expect(await run(t, ['install', 'aider', '--user'])).toBe(0);
    expect(stdoutText(t)).toContain('bereits vollständig');
    // Datei ist byte-identisch geblieben (keine Duplikation).
    expect(readConfig(userConfigPath())).toBe(ersteVersion);
  });
});

describe('install aider: Merge & Deinstallation', () => {
  it('bewahrt fremde Zeilen und deinstalliert rückstandsfrei', async () => {
    // Eine fremde Aider-Option, die erhalten bleiben muss.
    mkdirSync(path.dirname(userConfigPath()), { recursive: true });
    writeFileSync(userConfigPath(), 'dark-mode: true\n', 'utf8');

    expect(await run(t, ['install', 'aider', '--user'])).toBe(0);
    let conf = readConfig(userConfigPath());
    expect(conf).toContain('dark-mode: true');
    expect(isAuditWallAiderInstalled(conf)).toBe(true);

    expect(await run(t, ['uninstall', 'aider', '--user'])).toBe(0);
    conf = readConfig(userConfigPath());
    // Der verwaltete Block ist restlos weg, die fremde Zeile ist erhalten.
    expect(isAuditWallAiderInstalled(conf)).toBe(false);
    expect(conf).toContain('dark-mode: true');
    expect(conf).not.toContain('analytics: false');
  });
});

describe('install aider: Scope & Routing', () => {
  it('--project schreibt in <cwd>/.aider.conf.yml', async () => {
    expect(await run(t, ['install', 'aider', '--project'])).toBe(0);
    const projektPfad = path.join(t.root, '.aider.conf.yml');
    expect(existsSync(projektPfad)).toBe(true);
    expect(readConfig(projektPfad)).toContain('analytics: false');
  });

  it('--user und --project zugleich → Bedienungsfehler', async () => {
    expect(await run(t, ['install', 'aider', '--user', '--project'])).toBe(2);
    expect(stderrText(t)).toContain('nur EINEN Scope');
  });

  it('unbekanntes Deinstallationsziel → Bedienungsfehler nennt aider', async () => {
    expect(await run(t, ['uninstall', 'unbekannt'])).toBe(2);
    expect(stderrText(t)).toContain('aider');
  });

  it('uninstall aider ohne vorhandene Datei meldet „nichts zu entfernen"', async () => {
    expect(await run(t, ['uninstall', 'aider', '--user'])).toBe(0);
    expect(stdoutText(t)).toContain('nichts zu entfernen');
  });
});
