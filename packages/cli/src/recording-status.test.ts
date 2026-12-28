import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { AUDITWALL_HOOK_EVENTS } from '@auditwall/claude-adapter';

import {
  claudeRecordingStatus,
  claudeSettingsFiles,
  claudeUserSettingsPath,
  fehlendeEreignisse,
  managedSettingsPath,
} from './recording-status.js';

let basis: string;
let home: string;
let projekt: string;
let verwaltet: string;

beforeEach(() => {
  basis = mkdtempSync(path.join(os.tmpdir(), 'auditwall-status-'));
  home = path.join(basis, 'home');
  projekt = path.join(basis, 'projekt');
  verwaltet = path.join(basis, 'org', 'managed-settings.json');
  mkdirSync(projekt, { recursive: true });
});

afterEach(() => {
  rmSync(basis, { recursive: true, force: true });
});

function schreibe(datei: string, inhalt: unknown): void {
  mkdirSync(path.dirname(datei), { recursive: true });
  writeFileSync(datei, typeof inhalt === 'string' ? inhalt : JSON.stringify(inhalt), 'utf8');
}

function hooks(ereignisse: readonly string[] = AUDITWALL_HOOK_EVENTS): Record<string, unknown> {
  const gruppe = [{ hooks: [{ type: 'command', command: 'auditwall hook' }] }];
  return { hooks: Object.fromEntries(ereignisse.map((name) => [name, gruppe])) };
}

const status = (ordner = projekt): ReturnType<typeof claudeRecordingStatus> =>
  claudeRecordingStatus(claudeSettingsFiles({ HOME: home }, ordner, verwaltet));
const nutzerdatei = (): string => path.join(home, '.claude', 'settings.json');
const projektdatei = (name = 'settings.json'): string => path.join(projekt, '.claude', name);

describe('claudeRecordingStatus', () => {
  it('ist vollständig, wenn die Hooks in irgendeiner Datei stehen', () => {
    schreibe(nutzerdatei(), hooks());
    schreibe(projektdatei(), { model: 'x' });
    expect(fehlendeEreignisse(status())).toEqual([]);
    expect(status().abgeschaltetIn).toBeNull();
  });

  it('nennt fehlende Ereignisse und zählt über mehrere Dateien zusammen', () => {
    const [erstes, ...rest] = AUDITWALL_HOOK_EVENTS;
    schreibe(nutzerdatei(), hooks(rest));
    expect(fehlendeEreignisse(status())).toEqual([erstes]);
    schreibe(projektdatei(), hooks([erstes]));
    expect(fehlendeEreignisse(status())).toEqual([]);
  });

  it('erkennt disableAllHooks in jeder der drei Dateien', () => {
    schreibe(nutzerdatei(), hooks());
    for (const datei of [projektdatei(), projektdatei('settings.local.json')]) {
      schreibe(datei, { disableAllHooks: true });
      expect(status().abgeschaltetIn?.pfad).toBe(datei);
    }
    rmSync(path.join(projekt, '.claude'), { recursive: true });
    schreibe(nutzerdatei(), { ...hooks(), disableAllHooks: true });
    expect(status().abgeschaltetIn?.pfad).toBe(nutzerdatei());
  });

  it('beachtet den Vorrang: false im Projekt hebt true beim Nutzer auf', () => {
    schreibe(nutzerdatei(), { ...hooks(), disableAllHooks: true });
    schreibe(projektdatei(), { disableAllHooks: false });
    expect(status().abgeschaltetIn).toBeNull();
  });

  it('meldet kaputte Dateien und wertet sie nicht', () => {
    schreibe(nutzerdatei(), '{kaputt');
    expect(status().unlesbar.map((datei) => datei.pfad)).toEqual([nutzerdatei()]);
    expect(fehlendeEreignisse(status())).toHaveLength(AUDITWALL_HOOK_EVENTS.length);
    schreibe(nutzerdatei(), 'null');
    expect(status().unlesbar).toEqual([]);
  });

  it('findet die eigenen Projekteinstellungen im Hauptordner des Git-Projekts', () => {
    const unterordner = path.join(projekt, 'a', 'b');
    mkdirSync(unterordner, { recursive: true });
    mkdirSync(path.join(projekt, '.git'));
    writeFileSync(path.join(projekt, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    schreibe(nutzerdatei(), hooks());
    schreibe(projektdatei('settings.local.json'), { disableAllHooks: true });
    expect(status(unterordner).abgeschaltetIn?.pfad).toBe(projektdatei('settings.local.json'));
  });

  it('folgt bei einem weiteren Arbeitsbaum dem Verweis auf das ursprüngliche Projekt', () => {
    const baum = path.join(basis, 'baum');
    mkdirSync(path.join(projekt, '.git', 'worktrees', 'baum'), { recursive: true });
    schreibe(path.join(baum, '.git'), `gitdir: ${projekt}/.git/worktrees/baum\n`);
    schreibe(nutzerdatei(), hooks());
    schreibe(projektdatei('settings.local.json'), { disableAllHooks: true });
    expect(status(baum).abgeschaltetIn?.pfad).toBe(projektdatei('settings.local.json'));
  });
});

describe('Vorgaben der Organisation', () => {
  it('vorgegebene Hooks laufen weiter, auch wenn der Nutzer seine abschaltet', () => {
    schreibe(verwaltet, hooks());
    schreibe(nutzerdatei(), { disableAllHooks: true });
    expect(status().abgeschaltetIn).toBeNull();
    expect(fehlendeEreignisse(status())).toEqual([]);
  });

  it('eigene Hooks zählen dann nicht mehr mit', () => {
    schreibe(verwaltet, hooks(['PreToolUse']));
    schreibe(nutzerdatei(), hooks());
    expect(fehlendeEreignisse(status())).toEqual([]);
    schreibe(nutzerdatei(), { ...hooks(), disableAllHooks: true });
    expect(fehlendeEreignisse(status())).not.toContain('PreToolUse');
    expect(fehlendeEreignisse(status())).toContain('PostToolUse');
  });

  it('die Organisation kann alle oder nur die eigenen Hooks abschalten', () => {
    schreibe(nutzerdatei(), hooks());
    schreibe(verwaltet, { ...hooks(), disableAllHooks: true });
    expect(status().abgeschaltetIn?.pfad).toBe(verwaltet);
    schreibe(verwaltet, { allowManagedHooksOnly: true });
    expect(status().abgeschaltetIn?.pfad).toBe(verwaltet);
  });

  it('kennt den Ablageort je Betriebssystem', () => {
    expect(managedSettingsPath('darwin')).toMatch(/^\/Library\/.+\/managed-settings\.json$/);
    expect(managedSettingsPath('linux')).toBe('/etc/claude-code/managed-settings.json');
    expect(managedSettingsPath('win32')).toMatch(/^C:\\Program Files\\/);
  });
});

describe('claudeUserSettingsPath', () => {
  it('CLAUDE_CONFIG_DIR geht vor HOME, ohne beides gibt es keine Datei', () => {
    expect(claudeUserSettingsPath({ HOME: '/h' })).toBe(path.join('/h', '.claude/settings.json'));
    expect(claudeUserSettingsPath({ USERPROFILE: '/u' })).toBe(
      path.join('/u', '.claude/settings.json'),
    );
    expect(claudeUserSettingsPath({ HOME: '/h', CLAUDE_CONFIG_DIR: '/c' })).toBe(
      path.join('/c', 'settings.json'),
    );
    expect(claudeUserSettingsPath({ HOME: ' ', CLAUDE_CONFIG_DIR: '' })).toBeNull();
  });
});
