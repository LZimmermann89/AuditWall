/**
 * Tests der Vertrauensgrenze der PRIVILEGIERTEN Setup-IPC —
 * headless, ohne Electron-Fenster (Teil von `npm run verify`).
 *
 * Fokus:
 *   - ungültiger adapter/scope → fail-closed (validation),
 *   - ein untergeschobener Pfad/Command (settingsPath/command) → `.strict()`
 *     lehnt fail-closed ab (der Renderer kann Pfad/Command nicht einschleusen),
 *   - unbekannter Kanal → unknown_channel,
 *   - Fehler-Neutralisierung: kaputte Zieldatei → { code:'error' } OHNE
 *     absoluten-Pfad-/Stacktrace-Leak.
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { SETUP_IPC } from '../shared/channels.js';
import type { SetupStatus } from '../shared/types.js';
import { handleSetupIpc } from './setup-dispatch.js';
import type { SetupContext } from './setup-service.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const HOOK_SCRIPT = path.join(repoRoot, 'hooks', 'auditwall-hook.mjs');

let root: string;
let home: string;
let cwd: string;
let ctx: SetupContext;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-sd-root-'));
  home = mkdtempSync(path.join(os.tmpdir(), 'auditwall-sd-home-'));
  cwd = mkdtempSync(path.join(os.tmpdir(), 'auditwall-sd-cwd-'));
  ctx = {
    root,
    home,
    cwd,
    nodePath: process.execPath,
    nodeZuAlt: null,
    hookScriptPath: HOOK_SCRIPT,
  };
});

afterEach(() => {
  for (const p of [root, home, cwd]) {
    rmSync(p, { recursive: true, force: true });
  }
});

describe('handleSetupIpc: Vertrauensgrenze (fail-closed)', () => {
  it('lehnt einen unbekannten Kanal ab', () => {
    const res = handleSetupIpc('auditwall:setup:gibt-es-nicht', {}, ctx);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('unknown_channel');
    }
  });

  it('lehnt einen ungültigen adapter ab (validation)', () => {
    const res = handleSetupIpc(
      SETUP_IPC.setAdapterEnabled,
      { adapter: 'evil', scope: 'user', enabled: true },
      ctx,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('validation');
    }
  });

  it('lehnt einen ungültigen scope ab (validation)', () => {
    const res = handleSetupIpc(
      SETUP_IPC.setAdapterEnabled,
      { adapter: 'claude', scope: '/etc', enabled: true },
      ctx,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('validation');
    }
  });

  it('lehnt einen untergeschobenen settingsPath/command ab (.strict fail-closed)', () => {
    const res = handleSetupIpc(
      SETUP_IPC.setAdapterEnabled,
      {
        adapter: 'claude',
        scope: 'user',
        enabled: true,
        settingsPath: '/etc/cron.d/evil',
        command: 'rm -rf /',
      },
      ctx,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('validation');
    }
    // Es wurde nichts installiert (die verbotene Eingabe kam nie an den Installer).
    const status = handleSetupIpc(SETUP_IPC.getSetupStatus, {}, ctx);
    expect(status.ok).toBe(true);
    if (status.ok) {
      expect((status.data as SetupStatus).claude.installedUser).toBe(false);
    }
  });

  it('lehnt einen ungültigen Redaktionsmodus ab (validation)', () => {
    const res = handleSetupIpc(SETUP_IPC.setRedactionMode, { mode: 5 }, ctx);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('validation');
    }
  });
});

describe('handleSetupIpc: Erfolg + Fehler-Neutralisierung', () => {
  it('getSetupStatus liefert ein gültiges Ergebnis', () => {
    const res = handleSetupIpc(SETUP_IPC.getSetupStatus, {}, ctx);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const status = res.data as SetupStatus;
      expect(status.auditRoot).toBe(path.basename(root));
      expect(status.redactionMode).toBe(2);
    }
  });

  it('gibt weiter, warum sich kein Hook einrichten lässt', () => {
    const res = handleSetupIpc(
      SETUP_IPC.setAdapterEnabled,
      { adapter: 'claude', scope: 'user', enabled: true },
      { ...ctx, nodePath: null },
    );
    expect(res).toMatchObject({
      ok: false,
      error: { code: 'hook_unavailable', message: expect.stringContaining('Installiere Node.js') },
    });
  });

  it('neutralisiert einen Fehler bei kaputter settings.json ohne Pfad-/Stacktrace-Leak', () => {
    // Kaputtes (nicht-JSON) settings.json → der Installer wirft; der Dispatcher
    // MUSS das zu einem harmlosen typisierten Fehler neutralisieren.
    mkdirSync(path.join(home, '.claude'), { recursive: true });
    writeFileSync(path.join(home, '.claude', 'settings.json'), '{ kaputt', 'utf8');

    const res = handleSetupIpc(
      SETUP_IPC.setAdapterEnabled,
      { adapter: 'claude', scope: 'user', enabled: true },
      ctx,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('error');
      // Kein absoluter Pfad, kein Dateiname, kein Stacktrace im Klartext.
      expect(res.error.message).not.toContain(home);
      expect(res.error.message).not.toContain('settings.json');
      expect(res.error.message).not.toContain('HookSettingsError');
    }
  });
});
