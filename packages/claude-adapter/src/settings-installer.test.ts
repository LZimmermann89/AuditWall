import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  AUDITWALL_HOOK_EVENTS,
  CLAUDE_SESSION_END_TIMEOUT_SEC,
  computeHookConfigHash,
  installClaudeHooks,
  resolveClaudeSettingsPath,
} from './settings-installer.js';

// Eintragen, Ersetzen und Entfernen prüft `hook-settings.test.ts` (audit-store).

let tmp: string;

beforeEach(() => {
  tmp = mkdtempSync(path.join(os.tmpdir(), 'auditwall-claude-'));
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

describe('resolveClaudeSettingsPath', () => {
  it('zeigt auf .claude beim Nutzer oder im Projekt', () => {
    const opts = { home: '/heim', cwd: '/projekt' };
    expect(resolveClaudeSettingsPath('user', opts)).toBe(
      path.join('/heim', '.claude', 'settings.json'),
    );
    expect(resolveClaudeSettingsPath('project', opts)).toBe(
      path.join('/projekt', '.claude', 'settings.json'),
    );
  });

  it('nimmt CLAUDE_CONFIG_DIR nur für die Nutzerdatei', () => {
    const opts = { home: '/heim', cwd: '/projekt', configDir: '/anders' };
    expect(resolveClaudeSettingsPath('user', opts)).toBe(path.join('/anders', 'settings.json'));
    expect(resolveClaudeSettingsPath('user', { ...opts, configDir: '' })).toBe(
      path.join('/heim', '.claude', 'settings.json'),
    );
    expect(resolveClaudeSettingsPath('project', opts)).toBe(
      path.join('/projekt', '.claude', 'settings.json'),
    );
  });
});

describe('installClaudeHooks', () => {
  it('trägt jedes Ereignis ein, Matcher nur bei Werkzeugen, Zeitgrenze nur am Ende', () => {
    const settingsPath = path.join(tmp, 'settings.json');
    const command = 'auditwall hook';
    expect(installClaudeHooks({ settingsPath, command }).addedEvents).toEqual([
      ...AUDITWALL_HOOK_EVENTS,
    ]);

    const { hooks } = JSON.parse(readFileSync(settingsPath, 'utf8')) as {
      hooks: Record<string, { matcher?: string }[]>;
    };
    const mitMatcher = Object.keys(hooks).filter((event) => hooks[event]?.[0]?.matcher === '*');
    expect(mitMatcher.sort()).toEqual([
      'PermissionDenied',
      'PermissionRequest',
      'PostToolUse',
      'PostToolUseFailure',
      'PreToolUse',
    ]);
    expect(hooks['Stop']).toEqual([{ hooks: [{ type: 'command', command }] }]);
    expect(hooks['SessionEnd']).toEqual([
      { hooks: [{ type: 'command', command, timeout: CLAUDE_SESSION_END_TIMEOUT_SEC }] },
    ]);
  });

  it('bleibt mit der Zeitgrenze unter dem, was Claude Code am Sitzungsende erlaubt', () => {
    expect(CLAUDE_SESSION_END_TIMEOUT_SEC).toBeLessThanOrEqual(60);
  });
});

describe('computeHookConfigHash', () => {
  // Feste Werte: Der Hash steht in Akten und muss zwischen Fassungen vergleichbar bleiben.
  it('bleibt über Fassungen hinweg gleich', () => {
    const command = 'auditwall hook';
    expect(computeHookConfigHash({})).toBe(
      'sha256:62bd2d35a51b2eb5d60ede9b0b23314d2ab54adc1876df70955ffd1bd26af5a4',
    );
    expect(
      computeHookConfigHash({
        hooks: {
          SessionStart: [{ hooks: [{ type: 'command', command }] }],
          PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command }] }],
        },
      }),
    ).toBe('sha256:827a20dd7f393665b1425d60868a7835a3d80098478234a28b56db98dffaba4f');
  });
});
