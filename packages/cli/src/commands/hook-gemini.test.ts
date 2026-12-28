/**
 * Tests für den Hook-Runner mit Gemini-CLI-Adapter (`auditwall hook --gemini`):
 *   - Adapter-Erkennung: --gemini → Gemini-Normalizer (agent.name = "gemini-cli"),
 *     dasselbe Payload OHNE --gemini → Claude-Normalizer (agent.name = "claude-code"),
 *   - reale Gemini-BeforeTool/AfterTool-Payloads werden korrekt normalisiert
 *     (tool.pre/tool.post) und über DIESELBE Ingest-Pipeline protokolliert,
 *   - der sichtbare Prompt (BeforeAgent) / die Endantwort (AfterAgent) werden erfasst,
 *   - Sperren und Rückfragen gehen im Format von Gemini CLI auf stdout,
 *   - Fail-open bei nicht abgebildeten (modell-internen) Gemini-Events.
 */

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';

import { makeTestCtx, run, stdoutText, type TestCtx } from '../testing/helpers.js';

let t: TestCtx;
const CWD = '/home/dev/projekt';
const SID = 'geminisession1';

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

/** Baut ein Gemini-Hook-Payload (Basisfelder cwd/session_id + Zusatzfelder). */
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

describe('hook --gemini: Adapter-Erkennung', () => {
  it('SessionStart --gemini legt eine Session mit agent.name = "gemini-cli" an', async () => {
    expect(
      await run(
        t,
        ['hook', '--gemini'],
        payload({ hook_event_name: 'SessionStart', source: 'startup', model: 'gemini-2.5-pro' }),
      ),
    ).toBe(0);
    // Keine Claude-Entscheidungsausgabe auf stdout.
    expect(stdoutText(t)).toBe('');
    const evs = events(onlySessionDir());
    expect((evs[0]?.['agent'] as { name: string }).name).toBe('gemini-cli');
  });

  it('dasselbe Payload OHNE --gemini → Claude-Adapter (agent.name = "claude-code")', async () => {
    expect(await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }))).toBe(0);
    const evs = events(onlySessionDir());
    expect((evs[0]?.['agent'] as { name: string }).name).toBe('claude-code');
  });
});

describe('hook --gemini: Protokollierung realer Tool-Events', () => {
  it('BeforeTool → tool.pre und AfterTool → tool.post werden aufgezeichnet', async () => {
    await run(t, ['hook', '--gemini'], payload({ hook_event_name: 'SessionStart' }));
    // Reales BeforeTool-Payload (tool_name + tool_input, kein tool_call_id).
    await run(
      t,
      ['hook', '--gemini'],
      payload({
        hook_event_name: 'BeforeTool',
        tool_name: 'run_shell_command',
        tool_input: { command: 'ls -la' },
      }),
    );
    // Reales AfterTool-Payload (tool_response mit error === null = Erfolg).
    await run(
      t,
      ['hook', '--gemini'],
      payload({
        hook_event_name: 'AfterTool',
        tool_name: 'run_shell_command',
        tool_input: { command: 'ls -la' },
        tool_response: { llmContent: 'total 0', returnDisplay: 'total 0', error: null },
      }),
    );
    const evs = events(onlySessionDir());
    expect(evs.some((e) => e['event_type'] === 'tool.pre')).toBe(true);
    expect(evs.some((e) => e['event_type'] === 'tool.post')).toBe(true);
  });

  it('AfterTool mit tool_response.error → tool.error', async () => {
    await run(t, ['hook', '--gemini'], payload({ hook_event_name: 'SessionStart' }));
    await run(
      t,
      ['hook', '--gemini'],
      payload({
        hook_event_name: 'AfterTool',
        tool_name: 'run_shell_command',
        tool_input: { command: 'nope' },
        tool_response: { error: 'command not found' },
      }),
    );
    const evs = events(onlySessionDir());
    expect(evs.some((e) => e['event_type'] === 'tool.error')).toBe(true);
  });

  it('BeforeAgent → prompt.user (sichtbarer User-Prompt)', async () => {
    await run(t, ['hook', '--gemini'], payload({ hook_event_name: 'SessionStart' }));
    await run(
      t,
      ['hook', '--gemini'],
      payload({ hook_event_name: 'BeforeAgent', prompt: 'Bau mir eine Funktion' }),
    );
    const evs = events(onlySessionDir());
    expect(evs.some((e) => e['event_type'] === 'prompt.user')).toBe(true);
  });

  it('AfterAgent → assistant.message (sichtbare Endantwort)', async () => {
    await run(t, ['hook', '--gemini'], payload({ hook_event_name: 'SessionStart' }));
    await run(
      t,
      ['hook', '--gemini'],
      payload({ hook_event_name: 'AfterAgent', prompt_response: 'Fertig, hier ist der Code.' }),
    );
    const evs = events(onlySessionDir());
    expect(evs.some((e) => e['event_type'] === 'assistant.message')).toBe(true);
  });
});

describe('hook --gemini: Sperren und Rückfragen', () => {
  /** Meldet einen bevorstehenden Aufruf und liefert die Antwort an Gemini CLI. */
  async function vor(
    tool_name: string,
    tool_input: Record<string, unknown>,
  ): Promise<Record<string, unknown> | null> {
    t.stdoutLines.length = 0;
    const aufruf = { hook_event_name: 'BeforeTool', tool_name, tool_input };
    expect(await run(t, ['hook', '--gemini'], payload(aufruf))).toBe(0);
    const text = stdoutText(t);
    return text === '' ? null : (JSON.parse(text) as Record<string, unknown>);
  }
  const inDerAkte = (): unknown =>
    events(onlySessionDir()).findLast((e) => e['event_type'] === 'policy.decision')?.['policy'];

  it('sperrt ein zerstörerisches Kommando', async () => {
    expect(await vor('run_shell_command', { command: 'mkfs /dev/disk9' })).toEqual({
      decision: 'deny',
      reason: expect.stringContaining('block-mkfs') as string,
    });
    expect(inDerAkte()).toMatchObject({ action: 'block', enforced: true });
  });

  it('fragt nach und zeigt den Grund im Dialog', async () => {
    const antwort = await vor('run_shell_command', { command: 'git push origin main' });
    expect(antwort).toMatchObject({ decision: 'ask' });
    expect(antwort?.['systemMessage']).toContain('ask-git-push');
    expect(inDerAkte()).toMatchObject({ action: 'ask', enforced: true });
  });

  it.each([
    ['write_file', { file_path: '../anderswo.txt', content: 'x' }],
    ['replace', { file_path: '/etc/hosts', old_string: 'a', new_string: 'b' }],
    // Das Kommando läuft in `dir_path`, also zeigt `..` aus dem Projekt hinaus.
    ['run_shell_command', { command: 'echo x > ../anderswo.txt', dir_path: '.' }],
  ])('sperrt Schreiben außerhalb des Projekts: %s', async (name, eingabe) => {
    expect(await vor(name, eingabe)).toMatchObject({ decision: 'deny' });
  });

  it('rechnet relative Ziele ab dem Ordner, in dem das Kommando läuft', async () => {
    const eingabe = { command: 'echo x > ../im-projekt.txt', dir_path: 'packages/a' };
    expect(await vor('run_shell_command', eingabe)).toBeNull();
  });

  it.each([
    ['read_file', { file_path: '/home/dev/.ssh/id_rsa' }],
    ['read_many_files', { include: ['src/**', '/home/dev/.ssh/id_rsa'] }],
    ['grep_search', { pattern: 'x', dir_path: '/home/dev/.ssh', include_pattern: 'id_rsa' }],
  ])('fragt vor dem Lesen von Zugangsdaten: %s', async (name, eingabe) => {
    expect(await vor(name, eingabe)).toMatchObject({ decision: 'ask' });
  });

  it('fragt nach, wenn sich ein Aufruf nicht sicher verarbeiten lässt', async () => {
    let tief: unknown = 'x';
    for (let i = 0; i < 150; i += 1) tief = { a: tief };
    expect(await vor('run_shell_command', { command: 'ls', tief })).toMatchObject({
      decision: 'ask',
    });
  });

  it('hält nach einer Dateiänderung den Git-Stand fest', async () => {
    t.cleanup();
    t = makeTestCtx();
    const repo = path.join(t.root, 'repo');
    execFileSync('git', ['init', '-q', repo]);
    const eingabe = { file_path: 'a.txt', content: 'neu' };
    const ereignis = { cwd: repo, hook_event_name: 'AfterTool', tool_name: 'write_file' };
    await run(t, ['hook', '--gemini'], payload({ ...ereignis, tool_input: eingabe }));
    const post = events(onlySessionDir()).find((e) => e['event_type'] === 'tool.post');
    expect(post?.['git']).toBeDefined();
  });
});

describe('hook --gemini: Fail-open', () => {
  it('nicht abgebildetes (modell-internes) Gemini-Event (BeforeModel) → Exit 0, keine Session', async () => {
    expect(await run(t, ['hook', '--gemini'], payload({ hook_event_name: 'BeforeModel' }))).toBe(0);
    expect(stdoutText(t)).toBe('');
    expect(listSessions(t.root)).toHaveLength(0);
  });
});
