/**
 * Hook `ConfigChange`: Schaltet jemand die Aufzeichnung ab, steht das in der
 * Akte, bevor die Hooks verstummen.
 */

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';
import { AUDITWALL_HOOK_EVENTS, computeHookConfigHash } from '@auditwall/claude-adapter';

import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from '../testing/helpers.js';

const SID = 'aufzeichnung1';
let t: TestCtx;
let basis: string;
let projekt: string;
let nutzerdatei: string;

function hooks(ereignisse: readonly string[] = AUDITWALL_HOOK_EVENTS): Record<string, unknown> {
  const gruppe = [{ hooks: [{ type: 'command', command: 'auditwall hook' }] }];
  return { hooks: Object.fromEntries(ereignisse.map((name) => [name, gruppe])) };
}

function schreibe(datei: string, inhalt: unknown): void {
  mkdirSync(path.dirname(datei), { recursive: true });
  writeFileSync(datei, typeof inhalt === 'string' ? inhalt : JSON.stringify(inhalt), 'utf8');
}

beforeEach(() => {
  basis = mkdtempSync(path.join(os.tmpdir(), 'auditwall-config-'));
  projekt = path.join(basis, 'projekt');
  mkdirSync(projekt);
  nutzerdatei = path.join(basis, 'home', '.claude', 'settings.json');
  schreibe(nutzerdatei, hooks());
  t = makeTestCtx({ HOME: path.join(basis, 'home') });
});

afterEach(() => {
  t.cleanup();
  rmSync(basis, { recursive: true, force: true });
});

const hook = (name: string, felder: Record<string, unknown> = {}): Promise<number> =>
  run(
    t,
    ['hook'],
    JSON.stringify({ cwd: projekt, session_id: SID, hook_event_name: name, ...felder }),
  );
const geaendert = (source = 'user_settings', felder = {}): Promise<number> =>
  hook('ConfigChange', { source, ...felder });

function zeilen(datei: string): Array<Record<string, unknown>> {
  const [sitzung] = listSessions(t.root);
  return readFileSync(path.join(sitzung?.sessionDir ?? '', datei), 'utf8')
    .split('\n')
    .filter((zeile) => zeile !== '')
    .map((zeile) => JSON.parse(zeile) as Record<string, unknown>);
}
const entscheidungen = (): Array<Record<string, unknown>> =>
  zeilen('events.jsonl').filter((ereignis) => ereignis['event_type'] === 'policy.decision');
const erklaerung = (): string =>
  (entscheidungen().at(-1)?.['explanation'] as { summary: string } | undefined)?.summary ?? '';
const luecken = path.join('.auditwall', 'dropped-events.jsonl');

describe('ConfigChange', () => {
  it('hält fest, dass die Hooks abgeschaltet wurden, und greift nicht ein', async () => {
    await hook('SessionStart');
    schreibe(nutzerdatei, { ...hooks(), disableAllHooks: true });
    expect(await geaendert()).toBe(0);

    expect(stdoutText(t)).toBe('');
    expect(entscheidungen()).toHaveLength(1);
    expect(entscheidungen()[0]?.['risk']).toEqual({
      score: 8,
      level: 'high',
      signals: ['recording-off'],
    });
    expect(erklaerung()).toContain('abgeschaltet worden. Ursache: Nutzereinstellungen.');
    expect(erklaerung()).not.toContain(basis);
    const [zeile] = zeilen('policy-decisions.jsonl');
    expect(zeile).toMatchObject({ aktion: 'flag', event_id: entscheidungen()[0]?.['event_id'] });
    expect(existsSync(path.join(t.root, luecken))).toBe(false);

    await hook('SessionEnd');
    const [sitzung] = listSessions(t.root);
    expect(await run(t, ['verify', sitzung?.sessionDir ?? ''])).toBe(0);
  });

  it('nennt einzeln entfernte Hooks', async () => {
    await hook('SessionStart');
    schreibe(nutzerdatei, hooks(AUDITWALL_HOOK_EVENTS.filter((name) => name !== 'PreToolUse')));
    await geaendert();
    expect(erklaerung()).toContain('mehr eingetragen: PreToolUse.');
  });

  it('nennt eine Datei, die durch einen Schreibfehler wirkungslos wurde', async () => {
    await hook('SessionStart');
    schreibe(nutzerdatei, '{"hooks": ');
    await geaendert();
    expect(erklaerung()).toContain('wirkungslos: Nutzereinstellungen.');
  });

  it('schweigt, wenn die Aufzeichnung weiterläuft oder nur Skills betroffen sind', async () => {
    await hook('SessionStart');
    schreibe(nutzerdatei, { ...hooks(), model: 'opus' });
    await geaendert();
    schreibe(nutzerdatei, {});
    await geaendert('skills');
    expect(entscheidungen()).toEqual([]);
    await geaendert('project_settings');
    expect(entscheidungen()).toHaveLength(1);
  });

  it('schaut in das Projekt der Sitzung, auch nach einem Ordnerwechsel', async () => {
    await hook('SessionStart');
    schreibe(path.join(projekt, '.claude', 'settings.json'), { disableAllHooks: true });
    t.ctx.env['CLAUDE_PROJECT_DIR'] = projekt;
    await geaendert('project_settings', { cwd: basis });
    expect(entscheidungen()).toHaveLength(1);
    expect(erklaerung()).toContain('Projekteinstellungen');
  });

  it('gibt keinen Fehlalarm, wenn die Hooks nie in den Dateien standen', async () => {
    schreibe(nutzerdatei, { model: 'opus' });
    await hook('SessionStart');
    schreibe(nutzerdatei, { model: 'sonnet' });
    await geaendert();
    expect(entscheidungen()).toEqual([]);
  });

  it('hinterlässt ohne offene Sitzung einen Vermerk über die Lücke', async () => {
    schreibe(nutzerdatei, { disableAllHooks: true });
    expect(await geaendert()).toBe(0);
    const vermerk = readFileSync(path.join(t.root, luecken), 'utf8');
    expect(vermerk).toContain('recording-off');
    expect(vermerk).toContain(SID);
    expect(stderrText(t)).toContain('keine offene Sitzung');
  });

  it('gilt nur für Claude Code', async () => {
    schreibe(nutzerdatei, { disableAllHooks: true });
    const meldung = { cwd: projekt, session_id: SID, hook_event_name: 'ConfigChange' };
    await run(t, ['hook', '--codex'], JSON.stringify(meldung));
    await run(t, ['hook', '--gemini'], JSON.stringify(meldung));
    expect(listSessions(t.root)).toEqual([]);
    expect(existsSync(path.join(t.root, luecken))).toBe(false);
  });
});

describe('Hash der Hook-Konfiguration im Manifest', () => {
  const imManifest = (): string | null | undefined =>
    listSessions(t.root)[0]?.manifest?.hook_config_hash;

  it('kommt aus der Datei mit den Hooks, auch wenn das Projekt eine ohne sie hat', async () => {
    schreibe(path.join(projekt, '.claude', 'settings.json'), { model: 'opus' });
    await hook('SessionStart');
    expect(imManifest()).toBe(computeHookConfigHash(hooks()));
  });

  it('ist ohne jede Einstellungsdatei nicht erfasst', async () => {
    rmSync(nutzerdatei);
    await hook('SessionStart');
    expect(imManifest()).toBeNull();
  });
});
