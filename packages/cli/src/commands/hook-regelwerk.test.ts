/**
 * Die Einstellungen aus `policy.json` wirken im Hook: verschärfen, abschalten,
 * eigene Regeln. Eine unlesbare Datei schaltet den Schutz nicht ab.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';
import { policyConfigPath } from '@auditwall/policy-engine';

import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from '../testing/helpers.js';

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

function schreibeRegeldatei(inhalt: unknown): void {
  const pfad = policyConfigPath(t.root);
  mkdirSync(path.dirname(pfad), { recursive: true });
  writeFileSync(pfad, typeof inhalt === 'string' ? inhalt : JSON.stringify(inhalt), 'utf8');
}

/** Schickt ein Ereignis durch den Hook und liefert die Entscheidung an den Agenten. */
async function hook(
  ereignis: Record<string, unknown>,
  flags: string[] = [],
): Promise<string | undefined> {
  t.stdoutLines.length = 0;
  const eingabe = { cwd: '/home/dev/projekt', session_id: 'regelwerk1', ...ereignis };
  expect(await run(t, ['hook', ...flags], JSON.stringify(eingabe))).toBe(0);
  const ausgabe = stdoutText(t);
  if (ausgabe === '') return undefined;
  const antwort = JSON.parse(ausgabe) as {
    decision?: string;
    hookSpecificOutput?: { permissionDecision: string };
  };
  return antwort.decision ?? antwort.hookSpecificOutput?.permissionDecision;
}

function bash(command: string): Record<string, unknown> {
  return { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command } };
}

function zeilen(datei: string): Array<Record<string, unknown>> {
  const akte = listSessions(t.root)[0];
  if (akte === undefined) throw new Error('Keine Akte angelegt.');
  return readFileSync(path.join(akte.sessionDir, datei), 'utf8')
    .split('\n')
    .filter((z) => z.trim() !== '')
    .map((z) => JSON.parse(z) as Record<string, unknown>);
}

describe('Regelwerk im Hook', () => {
  it('ohne policy.json gelten die Standardregeln', async () => {
    expect(await hook(bash('git push origin main'))).toBe('ask');
    expect(zeilen('policy-decisions.jsonl')[0]?.['regelwerk']).toBe('standard');
  });

  it('eine verschärfte Regel sperrt', async () => {
    schreibeRegeldatei({ rules: [{ id: 'ask-git-push', aktion: 'block' }] });
    expect(await hook(bash('git push origin main'))).toBe('deny');
    const zeile = zeilen('policy-decisions.jsonl')[0];
    expect(zeile?.['aktion']).toBe('block');
    expect(zeile?.['regelwerk']).toBe('policy.json');
  });

  it('eine abgeschaltete Regel greift nicht mehr, die übrigen schon', async () => {
    schreibeRegeldatei({ rules: [{ id: 'ask-git-push', enabled: false }] });
    expect(await hook(bash('git push origin main'))).toBeUndefined();
    expect(await hook(bash('rm -rf /'))).toBe('deny');
  });

  it('eine eigene Regel greift vor der Ausführung', async () => {
    schreibeRegeldatei({
      rules: [{ id: 'eigene', aktion: 'block', match: { command_regex: 'deploy-live' } }],
    });
    expect(await hook(bash('./deploy-live.sh'))).toBe('deny');
    expect(await hook(bash('./deploy-test.sh'))).toBeUndefined();
  });

  it('eine eigene Regel auf die Ausgabe wird nach der Ausführung festgehalten', async () => {
    schreibeRegeldatei({
      rules: [{ id: 'eigene-ausgabe', aktion: 'flag', match: { output_regex: 'VERTRAULICH' } }],
    });
    await hook({
      hook_event_name: 'PostToolUse',
      tool_name: 'Bash',
      tool_input: { command: 'cat notiz.txt' },
      tool_response: { exit_code: 0, stdout: 'VERTRAULICH: Entwurf' },
    });
    expect(zeilen('policy-decisions.jsonl')[0]?.['matched_rules']).toEqual([
      expect.objectContaining({ id: 'eigene-ausgabe', aktion: 'flag' }),
    ]);
  });

  it('eine geänderte Regel gilt ab dem nächsten Aufruf', async () => {
    expect(await hook(bash('git push origin main'))).toBe('ask');
    schreibeRegeldatei({ rules: [{ id: 'ask-git-push', aktion: 'block' }] });
    expect(await hook(bash('git push origin main'))).toBe('deny');
  });

  it.each([
    ['kein JSON', '{ rules: '],
    ['falsches Schema', { rules: [{ id: 'ask-git-push', aktion: 'verboten' }] }],
  ])('unlesbare Datei (%s): Standardregeln gelten, Meldung und Akte sagen es', async (_, datei) => {
    schreibeRegeldatei(datei);
    expect(await hook(bash('rm -rf /'))).toBe('deny');
    expect(stderrText(t)).toContain('Es gelten die Standardregeln');
    expect(zeilen('policy-decisions.jsonl')[0]?.['regelwerk']).toBe(
      'standard-weil-policy.json-unlesbar',
    );
    const ereignis = zeilen('events.jsonl').find((e) => e['event_type'] === 'policy.decision');
    const text = (ereignis?.['explanation'] as { summary: string }).summary;
    expect(text).toContain('policy.json war nicht lesbar');
    // Der Pfad des Nutzers gehört nicht in die Akte.
    expect(text).not.toContain(t.root);
  });

  it('eine unwirksame eigene Regel wird gemeldet, der Rest gilt', async () => {
    schreibeRegeldatei({
      rules: [
        { id: 'kaputt', aktion: 'block', match: { command_regex: '(' } },
        { id: 'ask-git-push', aktion: 'block' },
      ],
    });
    expect(await hook(bash('git push origin main'))).toBe('deny');
    expect(stderrText(t)).toContain('kaputt');
  });

  it.each(['--codex', '--gemini'])(
    '%s: die Einstellung sperrt und steht in der Akte',
    async (flag) => {
      schreibeRegeldatei({ rules: [{ id: 'ask-git-push', aktion: 'block' }] });
      const ereignis = flag === '--gemini' ? 'BeforeTool' : 'PreToolUse';
      const werkzeug = flag === '--gemini' ? 'run_shell_command' : 'Bash';
      const aufruf = { tool_name: werkzeug, tool_input: { command: 'git push' } };
      expect(await hook({ hook_event_name: ereignis, ...aufruf }, [flag])).toBe('deny');
      expect(zeilen('policy-decisions.jsonl')[0]?.['aktion']).toBe('block');
    },
  );
});
