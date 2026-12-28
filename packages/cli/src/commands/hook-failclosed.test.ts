/**
 * Regression:
 * Stürzt die Policy-Auswertung auf angreiferkontrolliertem Input ab, darf der
 * Hook NICHT still durchlassen (fail-open), sondern muss konservativ
 * eskalieren (fail-CLOSED → `ask`, bei Codex mangels Rückfrage → `deny`). Hier werden
 * `evaluate` und die Normalisierung gezielt zum Werfen gebracht.
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { listSessions } from '@auditwall/audit-store';

import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from '../testing/helpers.js';

vi.mock('@auditwall/policy-engine', async (importActual) => {
  const actual = await importActual<typeof import('@auditwall/policy-engine')>();
  return {
    ...actual,
    evaluate: () => {
      throw new RangeError('Maximum call stack size exceeded');
    },
  };
});

/** Lässt die Normalisierung scheitern, sobald ein Aufruf dieses Werkzeug nennt. */
const KAPUTT = 'normalisierung-wirft';

vi.mock('@auditwall/codex-adapter', async (importActual) => {
  const actual = await importActual<typeof import('@auditwall/codex-adapter')>();
  return {
    ...actual,
    normalizeCodexEvent: (...args: Parameters<typeof actual.normalizeCodexEvent>) => {
      if (JSON.stringify(args[0]).includes('normalisierung-wirft')) throw new RangeError('Stapel');
      return actual.normalizeCodexEvent(...args);
    },
  };
});

vi.mock('@auditwall/gemini-cli-adapter', async (importActual) => {
  const actual = await importActual<typeof import('@auditwall/gemini-cli-adapter')>();
  return {
    ...actual,
    normalizeGeminiEvent: (...args: Parameters<typeof actual.normalizeGeminiEvent>) => {
      if (JSON.stringify(args[0]).includes('normalisierung-wirft')) throw new RangeError('Stapel');
      return actual.normalizeGeminiEvent(...args);
    },
  };
});

let t: TestCtx;
const CWD = '/home/dev/projekt';
const SID = 'failclosed01';

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
  vi.restoreAllMocks();
});

function payload(obj: Record<string, unknown>): string {
  return JSON.stringify({ cwd: CWD, session_id: SID, ...obj });
}

describe('hook: fail-CLOSED bei Policy-Absturz', () => {
  it('gibt bei geworfener Auswertung ein ask (deny/ask) statt stillem Durchlass aus', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    t.stdoutLines.length = 0;

    expect(
      await run(
        t,
        ['hook'],
        payload({
          hook_event_name: 'PreToolUse',
          tool_name: 'Bash',
          tool_input: { command: 'rm -rf /' },
        }),
      ),
    ).toBe(0);

    // Entscheidungskanal: NICHT leer (kein fail-open) — konservativ ask.
    const out = stdoutText(t);
    expect(out).not.toBe('');
    const parsed = JSON.parse(out) as {
      hookSpecificOutput: { permissionDecision: string };
    };
    expect(parsed.hookSpecificOutput.permissionDecision).toBe('ask');
    // Der Fehler wird auf stderr vermerkt.
    expect(stderrText(t)).toContain('Policy-Auswertung fehlgeschlagen');

    // Das Event wird trotzdem protokolliert (Session existiert).
    const sessions = listSessions(t.root);
    expect(sessions).toHaveLength(1);
    const dir = (sessions[0] as { sessionDir: string }).sessionDir;
    const roh = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(roh).toContain('tool.pre');
  });

  it.each([
    ['Codex, Auswertung', '--codex', 'PreToolUse', 'Bash', '"permissionDecision":"deny"'],
    ['Codex, Normalisierung', '--codex', 'PreToolUse', KAPUTT, '"permissionDecision":"deny"'],
    ['Gemini CLI, Auswertung', '--gemini', 'BeforeTool', 'run_shell_command', '"decision":"ask"'],
    ['Gemini CLI, Normalisierung', '--gemini', 'BeforeTool', KAPUTT, '"decision":"ask"'],
  ])('%s: der Aufruf läuft nicht ungeprüft', async (_, flag, ereignis, tool_name, erwartet) => {
    const aufruf = { hook_event_name: ereignis, tool_name, tool_input: { command: 'ls' } };
    expect(await run(t, ['hook', flag], payload(aufruf))).toBe(0);
    expect(stdoutText(t)).toContain(erwartet);

    if (tool_name !== KAPUTT) return;
    const luecke = readFileSync(path.join(t.root, '.auditwall', 'dropped-events.jsonl'), 'utf8');
    expect(JSON.parse(luecke)).toMatchObject({
      event_type: ereignis,
      aktion: flag === '--codex' ? 'block' : 'ask',
    });
  });

  it('nach dem Aufruf antwortet der Hook nicht mehr', async () => {
    const aufruf = { hook_event_name: 'PostToolUse', tool_name: KAPUTT, tool_input: {} };
    expect(await run(t, ['hook', '--codex'], payload(aufruf))).toBe(0);
    expect(stdoutText(t)).toBe('');
  });
});
