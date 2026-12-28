import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  computeGeminiHookConfigHash,
  GEMINI_HOOK_EVENTS,
  GEMINI_HOOK_TIMEOUT_MS,
  installGeminiHooks,
  resolveGeminiSettingsPath,
} from './hooks-installer.js';

// Eintragen, Ersetzen und Entfernen prüft `hook-settings.test.ts` (audit-store).

const COMMAND = 'auditwall hook --gemini';

let tmp: string;

beforeEach(() => {
  tmp = mkdtempSync(path.join(os.tmpdir(), 'auditwall-gemini-'));
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

describe('resolveGeminiSettingsPath', () => {
  it('zeigt auf .gemini beim Nutzer oder im Projekt', () => {
    const opts = { home: '/heim', cwd: '/projekt' };
    expect(resolveGeminiSettingsPath('user', opts)).toBe(
      path.join('/heim', '.gemini', 'settings.json'),
    );
    expect(resolveGeminiSettingsPath('project', opts)).toBe(
      path.join('/projekt', '.gemini', 'settings.json'),
    );
  });
});

describe('installGeminiHooks', () => {
  it('trägt jedes Ereignis mit Namen, Matcher und Zeitgrenze ein', () => {
    const settingsPath = path.join(tmp, 'settings.json');
    expect(installGeminiHooks({ settingsPath, command: COMMAND }).addedEvents).toEqual([
      ...GEMINI_HOOK_EVENTS,
    ]);

    const hook = {
      name: 'auditwall',
      type: 'command',
      command: COMMAND,
      timeout: GEMINI_HOOK_TIMEOUT_MS,
    };
    const { hooks } = JSON.parse(readFileSync(settingsPath, 'utf8')) as {
      hooks: Record<string, unknown>;
    };
    for (const event of GEMINI_HOOK_EVENTS) {
      expect(hooks[event]).toEqual([{ matcher: '.*', hooks: [hook] }]);
    }
  });

  it('ersetzt Einträge, deren Skript es nicht mehr gibt', () => {
    const settingsPath = path.join(tmp, 'settings.json');
    installGeminiHooks({ settingsPath, command: 'node /gibt/es/nicht/auditwall-hook.mjs' });
    expect(installGeminiHooks({ settingsPath, command: COMMAND }).replacedEvents).toEqual([
      ...GEMINI_HOOK_EVENTS,
    ]);
  });
});

describe('computeGeminiHookConfigHash', () => {
  // Feste Werte: Der Hash steht in Akten und muss zwischen Fassungen vergleichbar bleiben.
  it('bleibt über Fassungen hinweg gleich', () => {
    const hooks = [{ type: 'command', command: COMMAND }];
    expect(computeGeminiHookConfigHash({})).toBe(
      'sha256:aff443d9ea6ac445bfe1e1fe49a423dbddc31badd5d1c788589f61457a72d908',
    );
    expect(
      computeGeminiHookConfigHash({
        hooks: { SessionStart: [{ hooks }], BeforeTool: [{ matcher: '.*', hooks }] },
      }),
    ).toMatch(/^sha256:[0-9a-f]{64}$/);
  });
});
