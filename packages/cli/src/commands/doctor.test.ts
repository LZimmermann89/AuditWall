/**
 * Tests für `auditwall doctor` — Diagnose, Fingerprint, Fehlerpfade.
 */

import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { ensureKeyPair, loadPublicKey } from '@auditwall/audit-store';

import { makeTestCtx, run, stdoutText, type TestCtx } from '../testing/helpers.js';
import { publicKeyFingerprint, runDoctor } from './doctor.js';

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

describe('auditwall doctor', () => {
  it('legt Konfiguration + Schlüssel an und zeigt den Public-Key-Fingerprint (Exit 0)', async () => {
    expect(await run(t, ['doctor'])).toBe(0);
    const ausgabe = stdoutText(t);
    expect(ausgabe).toContain('Node-Version');
    expect(ausgabe).toContain('Audit-Root beschreibbar');
    expect(ausgabe).toContain('aus AUDITWALL_HOME');
    expect(ausgabe).toContain('config.json valide');
    expect(ausgabe).toContain('Redaktionsmodus 2 (Standard');
    expect(ausgabe).toContain('Ed25519-Schlüsselpaar');
    expect(ausgabe).toContain('private-key.pem Dateirechte: 0600');
    expect(ausgabe).toMatch(/Public-Key-Fingerprint: sha256(?::[0-9a-f]{2}){32}/);
    expect(ausgabe).toContain('Claude Code, dieses Projekt: nicht eingetragen');
    expect(ausgabe).toContain('auditwall install claude');
    expect(ausgabe).toContain('alle Prüfungen bestanden');
  });

  it('meldet eine zu alte Node-Version als Fehler (Exit 1)', () => {
    const code = runDoctor(t.ctx, 'v18.19.0');
    expect(code).toBe(1);
    expect(stdoutText(t)).toContain('[FEHLER]  Node-Version: v18.19.0');
  });

  it('meldet falsche Dateirechte des privaten Schlüssels (Exit 1)', async () => {
    await run(t, ['doctor']);
    const keyPfad = path.join(t.root, '.auditwall', 'private-key.pem');
    chmodSync(keyPfad, 0o644);
    t.stdoutLines.length = 0;
    const code = runDoctor(t.ctx);
    expect(code).toBe(1);
    expect(stdoutText(t)).toContain('statt 0600');
    expect(stdoutText(t)).toContain('chmod 600');
  });

  it('überspringt die Dateirechte-Prüfung unter Windows mit Hinweis', () => {
    const code = runDoctor(t.ctx, process.version, 'win32');
    expect(code).toBe(0);
    expect(stdoutText(t)).toContain('unter Windows übersprungen');
  });

  it('meldet eine kaputte config.json als Fehler (Exit 1)', async () => {
    await run(t, ['doctor']);
    writeFileSync(path.join(t.root, '.auditwall', 'config.json'), '{kaputt', 'utf8');
    t.stdoutLines.length = 0;
    const code = runDoctor(t.ctx);
    expect(code).toBe(1);
    expect(stdoutText(t)).toContain('[FEHLER]  Konfiguration');
  });
});

describe('auditwall doctor: zeichnet Claude Code noch auf?', () => {
  const einstellungen = (): string => path.join(t.root, '.claude', 'settings.json');
  const aendere = (umbau: (settings: Record<string, unknown>) => void): void => {
    const settings = JSON.parse(readFileSync(einstellungen(), 'utf8')) as Record<string, unknown>;
    umbau(settings);
    writeFileSync(einstellungen(), JSON.stringify(settings), 'utf8');
  };

  beforeEach(async () => {
    mkdirSync(path.join(t.root, '.claude'));
    await run(t, ['install', 'claude', '--project']);
    t.stdoutLines.length = 0;
  });

  it('nach der Installation gibt es nichts zu melden', () => {
    expect(runDoctor(t.ctx)).toBe(0);
    expect(stdoutText(t)).toContain('15 Ereignis(se)');
    expect(stdoutText(t)).not.toMatch(/WARNUNG|FEHLER/);
  });

  it('abgeschaltete Hooks sind ein Fehler (Exit 1)', () => {
    aendere((settings) => (settings['disableAllHooks'] = true));
    expect(runDoctor(t.ctx)).toBe(1);
    expect(stdoutText(t)).toContain('[FEHLER]  Claude Code: eingetragen, aber abgeschaltet');
    expect(stdoutText(t)).toContain(einstellungen());
  });

  it('ein fehlendes Ereignis ist eine Warnung mit Ausweg', () => {
    aendere((settings) => delete (settings['hooks'] as Record<string, unknown>)['ConfigChange']);
    expect(runDoctor(t.ctx)).toBe(0);
    expect(stdoutText(t)).toContain('[WARNUNG] Claude Code: für ConfigChange ist kein Hook');
  });
});

describe('publicKeyFingerprint', () => {
  it('ist deterministisch und enthält nie den Schlüssel selbst', () => {
    ensureKeyPair(t.root);
    const publicKey = loadPublicKey(t.root);
    const fp1 = publicKeyFingerprint(publicKey);
    const fp2 = publicKeyFingerprint(publicKey);
    expect(fp1).toBe(fp2);
    expect(fp1).toMatch(/^sha256(?::[0-9a-f]{2}){32}$/);
    const pem = readFileSync(path.join(t.root, '.auditwall', 'public-key.pem'), 'utf8');
    expect(fp1).not.toContain(pem.trim());
  });

  it('meldet eine unlesbare policy.json und unwirksame eigene Regeln', async () => {
    await run(t, ['doctor']);
    expect(stdoutText(t)).toContain('0 eigene Einstellungen in policy.json');

    const datei = path.join(t.root, '.auditwall', 'policy.json');
    writeFileSync(
      datei,
      JSON.stringify({ rules: [{ id: 'kaputt', match: { command_regex: '(' } }] }),
      'utf8',
    );
    t.stdoutLines.length = 0;
    expect(await run(t, ['doctor'])).toBe(1);
    expect(stdoutText(t)).toContain('»kaputt«');

    writeFileSync(datei, '{', 'utf8');
    t.stdoutLines.length = 0;
    expect(await run(t, ['doctor'])).toBe(1);
    expect(stdoutText(t)).toContain('nur die Standardregeln');
  });
});
