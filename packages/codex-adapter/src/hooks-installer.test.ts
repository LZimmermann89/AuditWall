import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  CODEX_HOOK_EVENTS,
  CODEX_SESSION_END_TIMEOUT_SEC,
  computeCodexHookConfigHash,
  installCodexHooks,
  resolveCodexHooksPath,
} from './hooks-installer.js';

// Eintragen, Ersetzen und Entfernen prüft `hook-settings.test.ts` (audit-store).

const COMMAND = 'auditwall hook --codex';

let tmp: string;

beforeEach(() => {
  tmp = mkdtempSync(path.join(os.tmpdir(), 'auditwall-codex-'));
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

describe('resolveCodexHooksPath', () => {
  it('zeigt auf .codex beim Nutzer oder im Projekt', () => {
    const opts = { home: '/heim', cwd: '/projekt' };
    expect(resolveCodexHooksPath('user', opts)).toBe(path.join('/heim', '.codex', 'hooks.json'));
    expect(resolveCodexHooksPath('project', opts)).toBe(
      path.join('/projekt', '.codex', 'hooks.json'),
    );
  });

  it('nimmt CODEX_HOME nur für die Nutzerdatei', () => {
    const opts = { home: '/heim', cwd: '/projekt', codexHome: '/anders' };
    expect(resolveCodexHooksPath('user', opts)).toBe(path.join('/anders', 'hooks.json'));
    expect(resolveCodexHooksPath('user', { ...opts, codexHome: ' ' })).toBe(
      path.join('/heim', '.codex', 'hooks.json'),
    );
    expect(resolveCodexHooksPath('project', opts)).toBe(
      path.join('/projekt', '.codex', 'hooks.json'),
    );
  });
});

describe('installCodexHooks', () => {
  it('trägt jedes Ereignis in einer Gruppe ohne Matcher ein, Zeitgrenze nur am Ende', () => {
    const settingsPath = path.join(tmp, 'hooks.json');
    expect(installCodexHooks({ settingsPath, command: COMMAND }).addedEvents).toEqual([
      ...CODEX_HOOK_EVENTS,
    ]);

    const { hooks } = JSON.parse(readFileSync(settingsPath, 'utf8')) as {
      hooks: Record<string, unknown>;
    };
    for (const event of CODEX_HOOK_EVENTS) {
      const ende = event === 'SessionEnd' ? { timeout: CODEX_SESSION_END_TIMEOUT_SEC } : {};
      expect(hooks[event]).toEqual([{ hooks: [{ type: 'command', command: COMMAND, ...ende }] }]);
    }
  });
});

describe('computeCodexHookConfigHash', () => {
  // Feste Werte: Der Hash steht in Akten und muss zwischen Fassungen vergleichbar bleiben.
  it('bleibt über Fassungen hinweg gleich und zählt den Matcher nicht mit', () => {
    const hooks = [{ type: 'command', command: COMMAND }];
    const ohne = { hooks: { PreToolUse: [{ hooks }], SessionStart: [{ hooks }] } };
    const mit = { hooks: { PreToolUse: [{ hooks }], SessionStart: [{ matcher: 'x', hooks }] } };
    expect(computeCodexHookConfigHash({})).toBe(
      'sha256:897924e364a503a5dd4045729e6ccc4c992f97b255bc3dc8fb1b55e708f052b6',
    );
    expect(computeCodexHookConfigHash(ohne)).toBe(
      'sha256:1d93c5bd7eb366376373362331f542e3ab10ed1b5a65b134177874186129a0b0',
    );
    expect(computeCodexHookConfigHash(mit)).toBe(computeCodexHookConfigHash(ohne));
  });
});
