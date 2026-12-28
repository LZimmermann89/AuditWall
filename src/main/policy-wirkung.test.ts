/**
 * Durchgehende Probe: Eine in der App gespeicherte Regel entscheidet im Hook.
 */

import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, expect, it } from 'vitest';

import { runCli } from 'auditwall';

import { savePolicyConfig } from './audit-service.js';

let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-wirkung-'));
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

async function entscheidungFuer(command: string): Promise<string | undefined> {
  const ausgabe: string[] = [];
  const eingabe = {
    hook_event_name: 'PreToolUse',
    session_id: 'wirkung1',
    cwd: '/home/dev/projekt',
    tool_name: 'Bash',
    tool_input: { command },
  };
  const code = await runCli(['hook'], {
    env: { AUDITWALL_HOME: root },
    cwd: root,
    out: (zeile) => ausgabe.push(zeile),
    err: () => undefined,
    readStdin: () => Promise.resolve(JSON.stringify(eingabe)),
  });
  expect(code).toBe(0);
  if (ausgabe.length === 0) return undefined;
  return (JSON.parse(ausgabe.join('\n')) as { hookSpecificOutput: { permissionDecision: string } })
    .hookSpecificOutput.permissionDecision;
}

it('sperrt, was in der App auf Sperren gestellt wurde, und lässt Abgeschaltetes durch', async () => {
  expect(await entscheidungFuer('git push origin main')).toBe('ask');

  savePolicyConfig(
    root,
    { rules: [{ id: 'ask-git-push', enabled: true, aktion: 'block' }] },
    '2026-07-06T00:00:00.000Z',
  );
  expect(await entscheidungFuer('git push origin main')).toBe('deny');

  savePolicyConfig(
    root,
    { rules: [{ id: 'ask-git-push', enabled: false }] },
    '2026-07-06T00:01:00.000Z',
  );
  expect(await entscheidungFuer('git push origin main')).toBeUndefined();
});
