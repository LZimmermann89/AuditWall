import { describe, expect, it } from 'vitest';

import {
  buildHookCommand,
  hookHindernis,
  HookHindernisError,
  type HookGrundlage,
} from './hook-command.js';

const GRUNDLAGE: HookGrundlage = {
  nodePath: '/opt/homebrew/bin/node',
  nodeZuAlt: null,
  hookScriptPath: '/Applications/AuditWall.app/Contents/Resources/app/hooks/auditwall-hook.mjs',
};

describe('buildHookCommand', () => {
  it('ruft das Skript der App mit dem gefundenen Node auf', () => {
    const erwartet = `"${GRUNDLAGE.nodePath}" "${GRUNDLAGE.hookScriptPath}"`;
    expect(buildHookCommand(GRUNDLAGE, false)).toBe(erwartet);
    expect(buildHookCommand(GRUNDLAGE, true)).toBe(`${erwartet} --codex`);
    expect(hookHindernis(GRUNDLAGE)).toBeNull();
  });

  it.each([
    ['kein Node', { nodePath: null }, 'wurde es nicht gefunden'],
    ['Node zu alt', { nodePath: null, nodeZuAlt: 18 }, 'nur Version 18'],
    [
      'App noch nicht verschoben',
      {
        hookScriptPath:
          '/private/var/folders/ab/T/AppTranslocation/1234/d/AuditWall.app/hooks/auditwall-hook.mjs',
      },
      'verschiebe die App in den Ordner „Programme“',
    ],
  ])('schreibt keinen Hook, der nicht laufen könnte: %s', (_name, aenderung, meldung) => {
    const grundlage = { ...GRUNDLAGE, ...aenderung };
    expect(hookHindernis(grundlage)).toContain(meldung);
    expect(() => buildHookCommand(grundlage, false)).toThrow(HookHindernisError);
  });
});
