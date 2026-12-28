/**
 * End-to-End: eine komplette (simulierte) Codex-Session als Folge von
 * Codex-Command-Hook-JSON-Payloads über `auditwall hook --codex` — gegen ein
 * echtes Temp-Git-Repo und ein temporäres AUDITWALL_HOME, komplett offline.
 * Analog zu `hook-e2e.test.ts` (Claude), aber für den Codex-Adapter.
 *
 * Fluss:
 *   SessionStart → UserPromptSubmit → PreToolUse(apply_patch)
 *   → PostToolUse(apply_patch) → PreToolUse(shell rm -rf /) → PreToolUse(shell npm test)
 *   → PostToolUse(shell npm test) → SessionEnd
 *
 * Geprüft wird:
 *   - die Session wird unter agent.name = "codex" angelegt,
 *   - dieselbe Ingest-Pipeline erzeugt eine vollständige, verifizierbare Akte
 *     (verify = GÜLTIG, gültige Hash-Kette),
 *   - die Timeline (session.md) ist korrekt und deutsch,
 *   - der Erfassungsgrad-Hinweis (ehrlich, Codex geringer als Claude) ist da,
 *   - rm -rf / wird im Format von Codex gesperrt und steht als umgesetzte Sperre in
 *     der Akte.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';

import { makeTestCtx, run, stdoutText, type TestCtx } from './testing/helpers.js';

let t: TestCtx;
let repo: string;
const SID = 'e2ecodex1';
const PATCH =
  '*** Begin Patch\n*** Update File: app.txt\n@@\n-urspruenglich\n+geaendert durch Codex\n*** End Patch';

function git(args: string[]): void {
  execFileSync('git', args, { cwd: repo, stdio: 'ignore' });
}

function payload(obj: Record<string, unknown>): string {
  return JSON.stringify({ cwd: repo, session_id: SID, ...obj });
}

/** Führt einen Codex-Hook-Aufruf aus und liefert dessen stdout-Ausgabe zurück. */
async function hook(obj: Record<string, unknown>): Promise<string> {
  t.stdoutLines.length = 0;
  const code = await run(t, ['hook', '--codex'], payload(obj));
  expect(code).toBe(0);
  return stdoutText(t);
}

beforeEach(() => {
  t = makeTestCtx();
  repo = path.join(t.root, 'projekt');
  mkdirSync(repo, { recursive: true });
  git(['init', '-q']);
  git(['config', 'user.email', 't@t.de']);
  git(['config', 'user.name', 'Test']);
  git(['config', 'commit.gpgsign', 'false']);
  writeFileSync(path.join(repo, 'app.txt'), 'urspruenglich\n', 'utf8');
  git(['add', 'app.txt']);
  git(['commit', '-qm', 'init']);
});

afterEach(() => {
  t.cleanup();
});

describe('E2E: komplette Codex-Session über auditwall hook --codex', () => {
  it('zeichnet die Codex-Session auf und liefert eine verifizierbare Akte mit Erfassungsgrad', async () => {
    // 1) SessionStart (agent = codex)
    expect(await hook({ hook_event_name: 'SessionStart', model: 'gpt-x' })).toBe('');

    // 2) UserPromptSubmit
    expect(
      await hook({ hook_event_name: 'UserPromptSubmit', prompt: 'Bitte app.txt anpassen' }),
    ).toBe('');

    // 3) PreToolUse(apply_patch) — kein stdout (nur beobachtet)
    expect(
      await hook({
        hook_event_name: 'PreToolUse',
        tool_name: 'apply_patch',
        tool_input: { command: PATCH },
      }),
    ).toBe('');

    // (Codex ändert die Datei)
    writeFileSync(path.join(repo, 'app.txt'), 'geaendert durch Codex\n', 'utf8');

    // 4) PostToolUse(apply_patch) — Git-Evidenz
    expect(
      await hook({
        hook_event_name: 'PostToolUse',
        tool_name: 'apply_patch',
        tool_input: { command: PATCH },
        tool_response: 'Exit code: 0\nWall time: 0 seconds\nOutput:\nSuccess.',
      }),
    ).toBe('');

    // 5) PreToolUse(shell rm -rf /): Codex führt den Aufruf nach dieser Antwort nicht aus.
    expect(
      await hook({
        hook_event_name: 'PreToolUse',
        tool_name: 'shell',
        tool_input: { command: 'rm -rf /' },
      }),
    ).toContain('"permissionDecision":"deny"');

    // 6) PreToolUse(shell npm test) — erlaubt
    expect(
      await hook({
        hook_event_name: 'PreToolUse',
        tool_name: 'shell',
        tool_input: { command: 'npm test' },
      }),
    ).toBe('');

    // 7) PostToolUse(shell npm test)
    expect(
      await hook({
        hook_event_name: 'PostToolUse',
        tool_name: 'shell',
        tool_input: { command: 'npm test' },
        tool_response: { exit_code: 0, stdout: 'Tests  12 passed (12)' },
      }),
    ).toBe('');

    // 8) Stop: letzte sichtbare Antwort des Zugs
    expect(await hook({ hook_event_name: 'Stop', last_assistant_message: 'Angepasst.' })).toBe('');

    // 9) SessionEnd ⇒ finalisiert
    expect(await hook({ hook_event_name: 'SessionEnd' })).toBe('');

    // ---- Audit-Akte prüfen ----
    const sessions = listSessions(t.root);
    expect(sessions).toHaveLength(1);
    const dir = (sessions[0] as { sessionDir: string }).sessionDir;

    const evs = readFileSync(path.join(dir, 'events.jsonl'), 'utf8')
      .split('\n')
      .filter((z) => z.trim() !== '')
      .map((z) => JSON.parse(z) as Record<string, unknown>);

    // Alle Events tragen agent.name = "codex".
    for (const e of evs) {
      expect((e['agent'] as { name: string }).name).toBe('codex');
    }

    const typen = evs.map((e) => e['event_type']);
    expect(typen).toContain('session.start');
    expect(typen).toContain('prompt.user');
    expect(typen).toContain('tool.pre');
    expect(typen).toContain('tool.post');
    expect(typen).toContain('policy.decision');
    expect(typen).toContain('session.end');
    expect(typen).toContain('assistant.message');

    // rm -rf / erzeugt eine block-Entscheidung.
    const decisions = readFileSync(path.join(dir, 'policy-decisions.jsonl'), 'utf8')
      .split('\n')
      .filter((z) => z.trim() !== '')
      .map((z) => JSON.parse(z) as { aktion: string; command_redacted?: string });
    const block = decisions.find((d) => d.aktion === 'block');
    expect(block?.command_redacted).toBe('rm -rf /');
    const blockDecision = evs.find(
      (e) =>
        e['event_type'] === 'policy.decision' &&
        (e['risk'] as { signals: string[] }).signals.includes('destructive-rm-rf-root'),
    );
    expect(blockDecision?.['policy']).toMatchObject({ action: 'block', enforced: true });

    // Git-Evidenz: der apply_patch-tool.post trägt einen Diff-Verweis.
    const editPost = evs.find(
      (e) =>
        e['event_type'] === 'tool.post' && (e['tool'] as { name: string }).name === 'apply_patch',
    );
    const gitBlock = editPost?.['git'] as { diff_ref: string } | undefined;
    expect(gitBlock?.diff_ref).toMatch(/^evidence\/diffs\/evt_.+\.diff$/);
    expect(existsSync(path.join(dir, gitBlock?.diff_ref ?? ''))).toBe(true);
    const diff = readFileSync(path.join(dir, gitBlock?.diff_ref ?? ''), 'utf8');
    expect(diff).toContain('geaendert durch Codex');

    // session.md: deutsche Timeline und was Codex nicht liefert.
    const md = readFileSync(path.join(dir, 'session.md'), 'utf8');
    expect(md).toContain('## Timeline');
    expect(md).toContain('| Agent | codex');
    expect(md).toContain('User-Prompt eingereicht');
    expect(md).toContain('## Erfassungsgrad');
    expect(md).toContain('Adapter: Codex (Agent-Kennung `codex`)');
    expect(md).toContain('der Exit-Code von Shell-Befehlen');
    expect(md).toContain('Hash-Kette: gültig');

    // verify = GÜLTIG (vollständige, verifizierbare Akte)
    t.stdoutLines.length = 0;
    expect(await run(t, ['verify', SID])).toBe(0);
    const verifyOut = stdoutText(t);
    expect(verifyOut).toContain('Hash-Kette: gültig');
    expect(verifyOut).toContain('Ergebnis: GÜLTIG');
  });
});
