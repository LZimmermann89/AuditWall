/**
 * Tests für den Hook-Runner mit Codex-Adapter (`auditwall hook --codex`):
 *   - Adapter-Erkennung: --codex → Codex-Normalizer (agent.name = "codex"),
 *     dasselbe Payload OHNE --codex → Claude-Normalizer (agent.name = "claude-code"),
 *   - Codex-Events werden über DIESELBE Ingest-Pipeline protokolliert,
 *   - Sperren gehen im Format von Codex auf stdout, Rückfragen nur als Warnung,
 *   - was sich nicht vollständig prüfen ließ, wird gesperrt statt nur gemeldet,
 *   - Fail-open bei nicht abgebildeten Codex-Events.
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';
import { computeCodexHookConfigHash } from '@auditwall/codex-adapter';

import { makeTestCtx, run, stdoutText, type TestCtx } from '../testing/helpers.js';

let t: TestCtx;
const CWD = '/home/dev/projekt';
const SID = 'codexsession1';

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

function payload(obj: Record<string, unknown>): string {
  return JSON.stringify({ cwd: CWD, session_id: SID, ...obj });
}

function onlySessionDir(): string {
  const sessions = listSessions(t.root);
  expect(sessions).toHaveLength(1);
  return (sessions[0] as { sessionDir: string }).sessionDir;
}

function events(dir: string): Array<Record<string, unknown>> {
  return readFileSync(path.join(dir, 'events.jsonl'), 'utf8')
    .split('\n')
    .filter((z) => z.trim() !== '')
    .map((z) => JSON.parse(z) as Record<string, unknown>);
}

describe('hook --codex: Adapter-Erkennung', () => {
  it('SessionStart --codex legt eine Session mit agent.name = "codex" an', async () => {
    expect(
      await run(
        t,
        ['hook', '--codex'],
        payload({ hook_event_name: 'SessionStart', model: 'gpt-x' }),
      ),
    ).toBe(0);
    expect(stdoutText(t)).toBe('');
    const evs = events(onlySessionDir());
    expect((evs[0]?.['agent'] as { name: string }).name).toBe('codex');
  });

  it('dasselbe Payload OHNE --codex → Claude-Adapter (agent.name = "claude-code")', async () => {
    expect(await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }))).toBe(0);
    const evs = events(onlySessionDir());
    expect((evs[0]?.['agent'] as { name: string }).name).toBe('claude-code');
  });

  it('akzeptiert den Codex-Discriminator-Alias »event« unter --codex', async () => {
    expect(await run(t, ['hook', '--codex'], payload({ event: 'SessionStart' }))).toBe(0);
    const evs = events(onlySessionDir());
    expect((evs[0]?.['agent'] as { name: string }).name).toBe('codex');
  });
});

describe('hook --codex: Protokollierung', () => {
  it('UserPromptSubmit --codex protokolliert prompt.user', async () => {
    await run(t, ['hook', '--codex'], payload({ hook_event_name: 'SessionStart' }));
    await run(
      t,
      ['hook', '--codex'],
      payload({ hook_event_name: 'UserPromptSubmit', prompt: 'Bau mir X' }),
    );
    const evs = events(onlySessionDir());
    expect(evs.some((e) => e['event_type'] === 'prompt.user')).toBe(true);
  });

  it('PostToolUse --codex (shell) protokolliert tool.post', async () => {
    await run(t, ['hook', '--codex'], payload({ hook_event_name: 'SessionStart' }));
    await run(
      t,
      ['hook', '--codex'],
      payload({
        hook_event_name: 'PostToolUse',
        tool_name: 'shell',
        tool_output: { stdout: 'ok' },
      }),
    );
    const evs = events(onlySessionDir());
    expect(evs.some((e) => e['event_type'] === 'tool.post')).toBe(true);
  });
});

describe('hook --codex: Sperren und Warnungen', () => {
  /** Meldet einen bevorstehenden Aufruf und liefert die Antwort an Codex. */
  async function vor(tool_name: string, command: string): Promise<Record<string, unknown> | null> {
    t.stdoutLines.length = 0;
    const aufruf = { hook_event_name: 'PreToolUse', tool_name, tool_input: { command } };
    expect(await run(t, ['hook', '--codex'], payload(aufruf))).toBe(0);
    const text = stdoutText(t);
    return text === '' ? null : (JSON.parse(text) as Record<string, unknown>);
  }
  /** Entscheidung der letzten Regelprüfung in der Akte. */
  const inDerAkte = (): unknown =>
    events(onlySessionDir()).findLast((e) => e['event_type'] === 'policy.decision')?.['policy'];

  it('sperrt ein zerstörerisches Kommando im Format von Codex', async () => {
    expect(await vor('Bash', 'mkfs /dev/disk9')).toEqual({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: expect.stringContaining('block-mkfs') as string,
      },
    });
    expect(inDerAkte()).toMatchObject({ action: 'block', enforced: true });
  });

  it('macht aus einer Rückfrage eine Warnung und behauptet keine Wirkung', async () => {
    // Auf `permissionDecision: "ask"` meldet Codex einen Fehler und führt trotzdem aus.
    const antwort = await vor('Bash', 'git push origin main');
    expect(Object.keys(antwort ?? {})).toEqual(['systemMessage']);
    expect(antwort?.['systemMessage']).toContain('ask-git-push');
    expect(antwort?.['systemMessage']).toContain('Codex kann hier nicht nachfragen');
    expect(inDerAkte()).toMatchObject({ action: 'ask', enforced: false });
  });

  it.each([
    ['Fülltext vor dem Kommando', `echo ${'x'.repeat(33_000)}; mkfs /dev/disk9`],
    ['offene Anführung', 'echo "abc; mkfs /dev/disk9'],
  ])('sperrt, was sich nicht vollständig prüfen lässt: %s', async (_, command) => {
    const antwort = await vor('Bash', command);
    expect(antwort).toMatchObject({ hookSpecificOutput: { permissionDecision: 'deny' } });
    expect(JSON.stringify(antwort)).toContain('kürzer oder einfacher');
    expect(inDerAkte()).toMatchObject({ action: 'block', enforced: true });
  });

  it('stuft ein langes Kommando nach dem Lauf nicht noch einmal ein', async () => {
    const eingabe = { command: `echo ${'x'.repeat(33_000)}` };
    const aufruf = { hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: eingabe };
    await run(t, ['hook', '--codex'], payload({ ...aufruf, tool_response: 'x' }));
    expect(inDerAkte()).toMatchObject({ action: 'allow' });
  });

  it('lässt einen großen Patch durch, dessen Dateien im Projekt liegen', async () => {
    const zeilen = Array.from({ length: 5_000 }, (_, i) => `+Zeile ${i}: rm -rf /`).join('\n');
    const patch = `*** Begin Patch\n*** Add File: gross.txt\n${zeilen}\n*** End Patch`;
    expect(await vor('apply_patch', patch)).toBeNull();
  });

  it('prüft jede Datei eines Patches, auch hinter 32.768 Zeichen', async () => {
    const fuellung = '+x\n'.repeat(20_000);
    const patch =
      `*** Begin Patch\n*** Add File: a.txt\n${fuellung}` +
      '*** Add File: ../anderswo.txt\n+x\n*** End Patch';
    expect(await vor('apply_patch', patch)).toMatchObject({
      hookSpecificOutput: { permissionDecision: 'deny' },
    });
  });

  it('prüft einen Patch, den Codex als Shell-Kommando meldet', async () => {
    const patch =
      "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: ../x.txt\n+x\n*** End Patch\nEOF";
    expect(await vor('Bash', patch)).toMatchObject({
      hookSpecificOutput: { permissionDecision: 'deny' },
    });
  });

  it('sperrt einen Aufruf, AuditWall nicht verarbeiten kann', async () => {
    // Zu viele Pfade: Der Rest bliebe ungeprüft.
    const dateien = Array.from({ length: 1_001 }, (_, i) => `*** Add File: d${i}.txt\n+x`);
    const patch = `*** Begin Patch\n${dateien.join('\n')}\n*** End Patch`;
    expect(await vor('apply_patch', patch)).toMatchObject({
      hookSpecificOutput: { permissionDecision: 'deny' },
    });
  });
});

describe('hook --codex: weitere Ereignisse', () => {
  it('hält Freigabebitte, Antwort und Subagenten fest', async () => {
    const folge = [
      { hook_event_name: 'SessionStart', transcript_path: null },
      {
        hook_event_name: 'PermissionRequest',
        tool_name: 'Bash',
        tool_input: { command: 'git push' },
      },
      { hook_event_name: 'SubagentStart' },
      { hook_event_name: 'SubagentStop' },
      { hook_event_name: 'Stop', last_assistant_message: 'Fertig.' },
    ];
    for (const ereignis of folge) await run(t, ['hook', '--codex'], payload(ereignis));
    // Nach Stop erwartet Codex JSON oder nichts, jeder andere Text gilt als Fehler.
    expect(stdoutText(t)).toBe('');
    const evs = events(onlySessionDir());
    expect(evs.map((e) => e['event_type'])).toEqual([
      'session.start',
      'approval.requested',
      'subagent.start',
      'subagent.stop',
      'assistant.message',
    ]);
    expect(JSON.stringify(evs[4])).toContain('Fertig.');
  });

  it('behält die lesbare Aufrufkennung von Codex', async () => {
    const aufruf = {
      tool_name: 'Bash',
      tool_input: { command: 'ls' },
      tool_use_id: 'call_AbC12345',
    };
    await run(t, ['hook', '--codex'], payload({ hook_event_name: 'PreToolUse', ...aufruf }));
    expect(events(onlySessionDir()).find((e) => e['event_type'] === 'tool.pre')?.['tool']).toEqual(
      expect.objectContaining({ use_id: 'call_AbC12345' }),
    );
  });

  it('liest den Hash der Hooks aus CODEX_HOME', async () => {
    const codexHome = path.join(t.root, 'eigenes-codex');
    t.ctx.env['HOME'] = path.join(t.root, 'home');
    t.ctx.env['CODEX_HOME'] = codexHome;
    await run(t, ['install', 'codex', '--user']);
    expect(existsSync(path.join(codexHome, 'hooks.json'))).toBe(true);
    await run(t, ['hook', '--codex'], payload({ hook_event_name: 'SessionStart' }));
    const datei = readFileSync(path.join(codexHome, 'hooks.json'), 'utf8');
    expect(listSessions(t.root)[0]?.manifest?.hook_config_hash).toBe(
      computeCodexHookConfigHash(JSON.parse(datei)),
    );
  });
});

describe('hook --codex: Fail-open', () => {
  it('nicht abgebildetes Codex-Event (Notification) → Exit 0, keine Session', async () => {
    expect(await run(t, ['hook', '--codex'], payload({ hook_event_name: 'Notification' }))).toBe(0);
    expect(stdoutText(t)).toBe('');
    expect(listSessions(t.root)).toHaveLength(0);
  });
});
