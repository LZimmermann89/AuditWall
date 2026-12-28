/**
 * Tests für den CLI-Dispatcher: Hilfe, Version, Fehlerpfade, Exit-Codes.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { CLI_NAME } from './index.js';
import { formatBanner } from './help.js';
import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from './testing/helpers.js';

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

describe('auditwall (Dispatcher)', () => {
  it('exportiert den offiziellen CLI-Namen', () => {
    expect(CLI_NAME).toBe('auditwall');
  });

  it('formatiert die Startzeile mit Name und Version', () => {
    const banner = formatBanner('auditwall', '0.1.0');
    expect(banner).toContain('auditwall v0.1.0');
    expect(banner).toContain('lokaler Rekorder');
  });

  it('zeigt ohne Argumente und mit --help die deutsche Übersichtshilfe', async () => {
    expect(await run(t, [])).toBe(0);
    expect(stdoutText(t)).toContain('Verwendung: auditwall <befehl>');
    expect(stdoutText(t)).toContain('kein Netzwerk, kein offener Port');

    t.stdoutLines.length = 0;
    expect(await run(t, ['--help'])).toBe(0);
    expect(stdoutText(t)).toContain('Befehle:');
    expect(stdoutText(t)).toContain('selftest');
  });

  it('zeigt die Version mit --version', async () => {
    expect(await run(t, ['--version'])).toBe(0);
    expect(stdoutText(t)).toMatch(/^auditwall \d+\.\d+\.\d+$/);
  });

  it('zeigt Befehlshilfe via »help <befehl>« und »<befehl> --help«', async () => {
    expect(await run(t, ['help', 'verify'])).toBe(0);
    expect(stdoutText(t)).toContain('Änderungen werden erkennbar, aber nicht unmöglich');

    t.stdoutLines.length = 0;
    expect(await run(t, ['ingest', '--help'])).toBe(0);
    expect(stdoutText(t)).toContain('Event-JSON von stdin');
  });

  it('zeigt »help« ohne Argument die Übersicht', async () => {
    expect(await run(t, ['help'])).toBe(0);
    expect(stdoutText(t)).toContain('Verwendung: auditwall <befehl>');
  });

  it('lehnt unbekannte Befehle mit Exit 2 ab', async () => {
    expect(await run(t, ['fliegen'])).toBe(2);
    expect(stderrText(t)).toContain('Unbekannter Befehl »fliegen«');
  });

  it('lehnt unbekannte Hilfe-Themen mit Exit 2 ab', async () => {
    expect(await run(t, ['help', 'fliegen'])).toBe(2);
    expect(stderrText(t)).toContain('Unbekannter Befehl »fliegen«');
  });

  it('lehnt unbekannte Optionen mit Exit 2 ab', async () => {
    expect(await run(t, ['sessions', '--laut'])).toBe(2);
    expect(stderrText(t)).toContain('Unbekannte Option »--laut«');
  });

  it('verlangt bei report/verify eine Session-Angabe (Exit 2)', async () => {
    expect(await run(t, ['report'])).toBe(2);
    expect(stderrText(t)).toContain('Bitte eine Session angeben');
    t.stderrLines.length = 0;
    expect(await run(t, ['verify'])).toBe(2);
    expect(stderrText(t)).toContain('Bitte eine Session angeben');
  });

  it('meldet unbekannte Sessions mit Exit 2 und Hinweis auf »sessions«', async () => {
    expect(await run(t, ['verify', 'gibt-es-nicht'])).toBe(2);
    expect(stderrText(t)).toContain('Keine Session zu »gibt-es-nicht« gefunden');
  });

  it('listet ohne Sessions einen freundlichen Hinweis', async () => {
    expect(await run(t, ['sessions'])).toBe(0);
    expect(stdoutText(t)).toContain('Keine Sessions gefunden');

    t.stdoutLines.length = 0;
    expect(await run(t, ['sessions', '--workspace', 'leer'])).toBe(0);
    expect(stdoutText(t)).toContain('Keine Sessions im Workspace »leer«');
  });
});
