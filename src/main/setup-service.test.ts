/**
 * Tests der PRIVILEGIERTEN Setup-IPC-Logik — headless, ohne
 * Electron-Fenster (Teil von `npm run verify`).
 *
 * Geprüft wird die zentrale Absicherung:
 *   - setAdapterEnabled installiert/deinstalliert über die ECHTEN Installer in
 *     ein tmp-HOME (Merge / Backup / idempotent / rückstandsfrei),
 *   - der Ziel-Pfad UND das Hook-Kommando kommen ausschließlich aus dem im Main
 *     fixierten Kontext (ein Renderer-gelieferter Pfad/Command ist strukturell
 *     nicht verwendbar),
 *   - das im Main berechnete Hook-Kommando ist absolut + lauffähig,
 *   - getSetupStatus spiegelt den echten Zustand und leakt keinen absoluten Pfad,
 *   - Modus 3 wird nicht über den Wizard aktiviert (Default bleibt 2).
 */

import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { ensureKeyPair, loadConfig } from '@auditwall/audit-store';
import { hooksInstalled } from '@auditwall/audit-store';

import {
  claudeHookCommand,
  codexHookCommand,
  getSetupStatus,
  runSetupSelftest,
  setAdapterEnabled,
  setRedactionMode,
  type SetupContext,
} from './setup-service.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const HOOK_SCRIPT = path.join(repoRoot, 'hooks', 'auditwall-hook.mjs');

let root: string;
let home: string;
let cwd: string;
let ctx: SetupContext;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-setup-root-'));
  home = mkdtempSync(path.join(os.tmpdir(), 'auditwall-setup-home-'));
  cwd = mkdtempSync(path.join(os.tmpdir(), 'auditwall-setup-cwd-'));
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

/** Pfad der Claude-settings.json im tmp-HOME (User-Scope). */
function userSettingsPath(): string {
  return path.join(home, '.claude', 'settings.json');
}

/** Liest die Claude-settings.json (User-Scope) als Objekt. */
function readUserSettings(): Record<string, unknown> {
  return JSON.parse(readFileSync(userSettingsPath(), 'utf8')) as Record<string, unknown>;
}

/** Backup-Dateien neben der settings.json (auditwall-backup-*). */
function backups(dir: string, base: string): string[] {
  return readdirSync(dir).filter((n) => n.startsWith(`${base}.auditwall-backup-`));
}

describe('setAdapterEnabled: Claude (echter Installer)', () => {
  it('installiert im User-Scope und trägt das im Main berechnete node-Kommando ein', () => {
    const status = setAdapterEnabled(ctx, { adapter: 'claude', scope: 'user', enabled: true });
    expect(status.claude.installedUser).toBe(true);
    expect(status.claude.installedProject).toBe(false);

    const settings = readUserSettings();
    expect(hooksInstalled(settings)).toBe(true);

    // Das eingetragene Kommando ist EXAKT das im Main berechnete (aus ctx), nicht
    // etwas Renderer-Geliefertes.
    const hooks = settings['hooks'] as Record<string, Array<{ hooks: Array<{ command: string }> }>>;
    const command = hooks['SessionStart']?.[0]?.hooks?.[0]?.command;
    expect(command).toBe(claudeHookCommand(ctx));
    expect(command).toContain(HOOK_SCRIPT.split(path.sep).join('/'));
    expect(command).not.toContain('--codex');
  });

  it('mergt (fremde Hooks bleiben erhalten) und legt ein Backup an', () => {
    // Bestehende settings.json mit einem FREMDEN Hook vorbereiten.
    mkdirSync(path.dirname(userSettingsPath()), { recursive: true });
    writeFileSync(
      userSettingsPath(),
      JSON.stringify(
        {
          hooks: {
            PreToolUse: [
              { matcher: '*', hooks: [{ type: 'command', command: 'mein-eigenes-tool' }] },
            ],
          },
          eigenesFeld: 42,
        },
        null,
        2,
      ),
      'utf8',
    );

    setAdapterEnabled(ctx, { adapter: 'claude', scope: 'user', enabled: true });

    const text = readFileSync(userSettingsPath(), 'utf8');
    expect(text).toContain('mein-eigenes-tool'); // fremder Hook bleibt
    expect(text).toContain('eigenesFeld'); // fremdes Feld bleibt
    expect(hooksInstalled(readUserSettings())).toBe(true);
    // Backup der Vorversion wurde angelegt.
    expect(backups(path.dirname(userSettingsPath()), 'settings.json').length).toBeGreaterThan(0);
  });

  it('ist idempotent (zweiter Aufruf ändert die Datei nicht)', () => {
    setAdapterEnabled(ctx, { adapter: 'claude', scope: 'user', enabled: true });
    const vorher = readFileSync(userSettingsPath(), 'utf8');
    setAdapterEnabled(ctx, { adapter: 'claude', scope: 'user', enabled: true });
    const nachher = readFileSync(userSettingsPath(), 'utf8');
    expect(nachher).toBe(vorher);
  });

  it('deinstalliert rückstandsfrei (fremde Hooks bleiben, kein auditwall-Rest)', () => {
    mkdirSync(path.dirname(userSettingsPath()), { recursive: true });
    writeFileSync(
      userSettingsPath(),
      JSON.stringify(
        {
          hooks: {
            PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'fremd-x' }] }],
          },
        },
        null,
        2,
      ),
      'utf8',
    );

    setAdapterEnabled(ctx, { adapter: 'claude', scope: 'user', enabled: true });
    expect(hooksInstalled(readUserSettings())).toBe(true);

    const status = setAdapterEnabled(ctx, { adapter: 'claude', scope: 'user', enabled: false });
    expect(status.claude.installedUser).toBe(false);

    const text = readFileSync(userSettingsPath(), 'utf8');
    expect(hooksInstalled(readUserSettings())).toBe(false);
    expect(text).toContain('fremd-x'); // fremder Hook bleibt
    expect(text).not.toContain('auditwall-hook'); // kein auditwall-Rest
  });
});

describe('setAdapterEnabled: Codex (echter Installer)', () => {
  it('installiert/deinstalliert im User-Scope mit --codex-Kommando', () => {
    const ein = setAdapterEnabled(ctx, { adapter: 'codex', scope: 'user', enabled: true });
    expect(ein.codex.installedUser).toBe(true);

    const hooksPath = path.join(home, '.codex', 'hooks.json');
    const rootObj = JSON.parse(readFileSync(hooksPath, 'utf8')) as {
      hooks: Record<string, Array<{ hooks: Array<{ command: string }> }>>;
    };
    const command = rootObj.hooks['SessionStart']?.[0]?.hooks[0]?.command;
    expect(command).toBe(codexHookCommand(ctx));
    expect(command).toContain('--codex');
    expect(hooksInstalled(rootObj)).toBe(true);

    const aus = setAdapterEnabled(ctx, { adapter: 'codex', scope: 'user', enabled: false });
    expect(aus.codex.installedUser).toBe(false);
  });

  it('trennt Scopes: Projekt-Scope schreibt in cwd, nicht in home', () => {
    setAdapterEnabled(ctx, { adapter: 'codex', scope: 'project', enabled: true });
    expect(existsSync(path.join(cwd, '.codex', 'hooks.json'))).toBe(true);
    expect(existsSync(path.join(home, '.codex', 'hooks.json'))).toBe(false);
  });

  it('nutzt CODEX_HOME für die Einträge des Nutzers', () => {
    const codexHome = path.join(home, 'eigenes-codex');
    const mitOrdner = { ...ctx, codexHome };
    const status = setAdapterEnabled(mitOrdner, { adapter: 'codex', scope: 'user', enabled: true });
    expect(status.codex.installedUser).toBe(true);
    expect(existsSync(path.join(codexHome, 'hooks.json'))).toBe(true);
    expect(getSetupStatus(ctx).codex.installedUser).toBe(false);
  });
});

describe('Hook-Kommando (im Main fixiert)', () => {
  it('ist absolut und lauffähig (node-Aufruf des gebündelten Wrappers)', () => {
    // Renderer liefert weder Pfad noch Kommando — beide kommen aus ctx.
    // Unter vitest löst der Resolver echtes node auf (nicht null).
    expect(ctx.nodePath).not.toBeNull();
    expect(path.isAbsolute(ctx.nodePath as string)).toBe(true);
    expect(path.isAbsolute(ctx.hookScriptPath)).toBe(true);
    expect(existsSync(ctx.hookScriptPath)).toBe(true);

    const cmd = claudeHookCommand(ctx);
    expect(cmd.startsWith(`"${ctx.nodePath}"`)).toBe(true);
    expect(cmd).toContain('auditwall-hook.mjs');

    // Tatsächlich ausführen: der Wrapper ist fail-open und beendet sich mit 0.
    // Unter vitest ist ctx.nodePath ein ECHTES node — genau das, was der Resolver
    // (node-interpreter.ts) im Nicht-Electron-Fall liefert und was hier verlangt
    // wird. Der Electron-Fall (execPath = App-Binary, würde hängen) ist in
    // node-interpreter.test.ts abgedeckt, damit diese Diskrepanz nicht mehr durch
    // „execPath == node unter vitest" maskiert wird.
    const res = spawnSync(ctx.nodePath as string, [ctx.hookScriptPath], {
      input: '',
      timeout: 20_000,
      encoding: 'utf8',
    });
    expect(res.status).toBe(0);
    expect(res.signal).toBeNull();
  });

  it('installiert fail-closed KEINEN Hook, wenn kein node aufgelöst wurde (nodePath=null)', () => {
    // Simuliert den Electron-Fall ohne auffindbares node: der Resolver liefert
    // null. Es darf dann KEIN (nicht lauffähiges) Kommando gebaut/geschrieben
    // werden — lieber gar kein Hook als ein still kaputter, hängender Hook.
    const ctxOhneNode: SetupContext = { ...ctx, nodePath: null };

    expect(() => claudeHookCommand(ctxOhneNode)).toThrow();
    expect(() => codexHookCommand(ctxOhneNode)).toThrow();
    expect(() =>
      setAdapterEnabled(ctxOhneNode, { adapter: 'claude', scope: 'user', enabled: true }),
    ).toThrow();

    // Fail-closed: es wurde NICHTS in die settings.json geschrieben.
    expect(existsSync(userSettingsPath())).toBe(false);
    expect(getSetupStatus(ctxOhneNode).claude.installedUser).toBe(false);

    // Deaktivieren braucht kein Kommando und funktioniert weiterhin (kein Wurf).
    const status = setAdapterEnabled(ctxOhneNode, {
      adapter: 'claude',
      scope: 'user',
      enabled: false,
    });
    expect(status.claude.installedUser).toBe(false);
  });
});

describe('getSetupStatus: spiegelt den echten Zustand, ohne Pfad-Leak', () => {
  it('meldet im Ausgangszustand alles false und keinen absoluten Pfad', () => {
    const status = getSetupStatus(ctx);
    const nichts = {
      installedUser: false,
      installedProject: false,
      brokenUser: false,
      brokenProject: false,
    };
    expect(status.claude).toEqual(nichts);
    expect(status.codex).toEqual(nichts);
    expect(status.keysPresent).toBe(false);
    expect(status.lastSelftest).toBeNull();
    expect(status.redactionMode).toBe(2);

    // auditRoot ist NUR der Basisname — kein absoluter Pfad, kein Separator.
    expect(status.auditRoot).toBe(path.basename(root));
    expect(status.auditRoot).not.toContain(path.sep);
    expect(path.isAbsolute(status.auditRoot)).toBe(false);
  });

  it('meldet keysPresent, sobald das Schlüsselpaar existiert', () => {
    expect(getSetupStatus(ctx).keysPresent).toBe(false);
    ensureKeyPair(root);
    expect(getSetupStatus(ctx).keysPresent).toBe(true);
  });

  it('spiegelt eine reale Claude-Installation im Projekt-Scope', () => {
    setAdapterEnabled(ctx, { adapter: 'claude', scope: 'project', enabled: true });
    const status = getSetupStatus(ctx);
    expect(status.claude.installedProject).toBe(true);
    expect(status.claude.installedUser).toBe(false);
  });
});

describe('Hook zeigt ins Leere', () => {
  it.each(['claude', 'codex'] as const)(
    '%s: wird nach dem Verschieben der App erkannt und durch erneutes Einschalten behoben',
    (adapter) => {
      const alterOrt = path.join(root, 'Alt', 'auditwall-hook.mjs');
      setAdapterEnabled(
        { ...ctx, hookScriptPath: alterOrt },
        { adapter, scope: 'user', enabled: true },
      );
      expect(getSetupStatus(ctx)[adapter]).toMatchObject({
        installedUser: true,
        brokenUser: true,
        brokenProject: false,
      });

      const status = setAdapterEnabled(ctx, { adapter, scope: 'user', enabled: true });
      expect(status[adapter]).toMatchObject({ installedUser: true, brokenUser: false });
    },
  );

  it('zeigt das gefundene Node ohne den Namen des Benutzers', () => {
    expect(getSetupStatus(ctx).hookNode).toBe(process.execPath);
    const nodePath = path.join(home, '.volta', 'bin', 'node');
    expect(getSetupStatus({ ...ctx, nodePath }).hookNode).toBe('~/.volta/bin/node');
  });

  it('sagt, was dem Hook im Weg steht', () => {
    expect(getSetupStatus(ctx).hookHindernis).toBeNull();
    const status = getSetupStatus({ ...ctx, nodePath: null, nodeZuAlt: 20 });
    expect(status.hookNode).toBeNull();
    expect(status.hookHindernis).toContain('nur Version 20');
  });
});

describe('setRedactionMode: contained in .auditwall/config.json', () => {
  it('schreibt Modus 1 und bewahrt bestehende Felder', () => {
    const res = setRedactionMode(ctx, { mode: 1 });
    expect(res.applied).toBe(true);
    expect(res.requiresOutOfBand).toBe(false);
    expect(res.effectiveMode).toBe(1);
    expect(res.status.redactionMode).toBe(1);

    const config = loadConfig(root);
    expect(config.redaction_mode).toBe(1);
    expect(config.workspace_default).toBe('default');

    // Die config.json liegt contained im Audit-Root.
    expect(existsSync(path.join(root, '.auditwall', 'config.json'))).toBe(true);
  });

  it('aktiviert Modus 3 NICHT über den Wizard (Default 2 bleibt wirksam)', () => {
    const res = setRedactionMode(ctx, { mode: 3 });
    expect(res.applied).toBe(false);
    expect(res.requiresOutOfBand).toBe(true);
    expect(res.effectiveMode).toBe(2);
    expect(res.hinweis).toContain('Modus 3');
    // Es wurde nichts auf 3 geschrieben.
    expect(getSetupStatus(ctx).redactionMode).toBe(2);
  });
});

describe('runSetupSelftest', () => {
  it('liefert ein verdichtetes, serialisierbares Ergebnis', () => {
    const res = runSetupSelftest();
    // Unter Windows gibt es keine automatische Socket-Prüfung.
    expect(res.outcome).toBe(process.platform === 'win32' ? 'unvollstaendig' : 'bestanden');
    expect(res.ranAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(res.details.length).toBeGreaterThan(0);
    // Kein absoluter Audit-Root im verdichteten Ergebnis.
    expect(res.details).not.toContain(root);
  });
});
