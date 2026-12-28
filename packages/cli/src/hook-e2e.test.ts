/**
 * End-to-End: eine komplette (simulierte) Claude-Code-Session als Folge von
 * Hook-JSON-Payloads über `auditwall hook` — gegen ein echtes Temp-Git-Repo
 * und ein temporäres AUDITWALL_HOME, komplett offline.
 *
 * Fluss:
 *   SessionStart → UserPromptSubmit → PreToolUse(Edit) → PostToolUse(Edit)
 *   → PreToolUse(Bash rm -rf / ⇒ BLOCK) → PreToolUse(Bash npm test)
 *   → PostToolUse(npm test) → Stop → SessionEnd
 *
 * Geprüft wird:
 *   - rm -rf / wird mit korrekter deny-Hook-Ausgabe geblockt + policy.decision,
 *   - Git-Evidenz (Diff) nach dem Edit,
 *   - vollständige, verifizierbare Audit-Akte (verify = gültig),
 *   - session.md liest sich als deutsche Timeline.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';

import { makeTestCtx, run, stdoutText, type TestCtx } from './testing/helpers.js';

let t: TestCtx;
let repo: string;
const SID = 'e2eclaude1';

function git(args: string[]): void {
  execFileSync('git', args, { cwd: repo, stdio: 'ignore' });
}

function payload(obj: Record<string, unknown>): string {
  return JSON.stringify({ cwd: repo, session_id: SID, ...obj });
}

/** Führt einen Hook-Aufruf aus und liefert dessen stdout-Ausgabe zurück. */
async function hook(obj: Record<string, unknown>): Promise<string> {
  t.stdoutLines.length = 0;
  const code = await run(t, ['hook'], payload(obj));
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

describe('E2E: komplette Claude-Session über auditwall hook', () => {
  it('zeichnet die Session auf, blockt rm -rf / und liefert eine verifizierbare Akte', async () => {
    // 1) SessionStart
    expect(await hook({ hook_event_name: 'SessionStart', model: 'claude-opus-4' })).toBe('');

    // 2) UserPromptSubmit
    expect(
      await hook({ hook_event_name: 'UserPromptSubmit', prompt: 'Bitte app.txt anpassen' }),
    ).toBe('');

    // 3) PreToolUse(Edit) — relativer Pfad im Workspace ⇒ erlaubt (kein stdout)
    expect(
      await hook({
        hook_event_name: 'PreToolUse',
        tool_name: 'Edit',
        tool_input: { file_path: 'app.txt' },
      }),
    ).toBe('');

    // (Edit findet statt)
    writeFileSync(path.join(repo, 'app.txt'), 'geaendert durch KI\n', 'utf8');

    // 4) PostToolUse(Edit) — Git-Evidenz
    expect(
      await hook({
        hook_event_name: 'PostToolUse',
        tool_name: 'Edit',
        tool_input: { file_path: 'app.txt' },
        tool_response: { success: true },
      }),
    ).toBe('');

    // 5) PreToolUse(Bash rm -rf /) ⇒ BLOCK (deny-Ausgabe auf stdout)
    const denyOut = await hook({
      hook_event_name: 'PreToolUse',
      tool_name: 'Bash',
      tool_input: { command: 'rm -rf /' },
    });
    const decision = JSON.parse(denyOut) as {
      hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string };
    };
    expect(decision.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(decision.hookSpecificOutput.permissionDecisionReason).toContain('block-rm-rf-root');

    // 6) PreToolUse(Bash npm test) ⇒ erlaubt
    expect(
      await hook({
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command: 'npm test' },
      }),
    ).toBe('');

    // 7) PostToolUse(npm test)
    expect(
      await hook({
        hook_event_name: 'PostToolUse',
        tool_name: 'Bash',
        tool_input: { command: 'npm test' },
        tool_response: { exit_code: 0, stdout: 'Tests  12 passed (12)' },
      }),
    ).toBe('');

    // 8) Stop (finale Assistant-Antwort; finalisiert die Session NICHT)
    expect(
      await hook({ hook_event_name: 'Stop', last_assistant_message: 'Fertig, Tests grün.' }),
    ).toBe('');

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
    const typen = evs.map((e) => e['event_type']);
    expect(typen).toContain('session.start');
    expect(typen).toContain('prompt.user');
    expect(typen).toContain('tool.pre');
    expect(typen).toContain('tool.post');
    expect(typen).toContain('policy.decision');
    expect(typen).toContain('assistant.message'); // aus Stop
    expect(typen).toContain('session.end');

    // rm -rf / erzeugt ein tool.pre (kritisch) UND ein policy.decision (block)
    const blockDecision = evs.find(
      (e) =>
        e['event_type'] === 'policy.decision' &&
        (e['risk'] as { signals: string[] }).signals.includes('destructive-rm-rf-root'),
    );
    expect(blockDecision).toBeDefined();

    // policy-decisions.jsonl enthält die Blockade-Zeile mit redigiertem Kommando
    const decisions = readFileSync(path.join(dir, 'policy-decisions.jsonl'), 'utf8')
      .split('\n')
      .filter((z) => z.trim() !== '')
      .map((z) => JSON.parse(z) as { aktion: string; command_redacted?: string });
    const block = decisions.find((d) => d.aktion === 'block');
    expect(block?.command_redacted).toBe('rm -rf /');

    // Git-Evidenz: der Edit-tool.post trägt einen Diff-Verweis, die Datei existiert
    const editPost = evs.find(
      (e) => e['event_type'] === 'tool.post' && (e['tool'] as { name: string }).name === 'Edit',
    );
    const gitBlock = editPost?.['git'] as { repo_root: string; diff_ref: string } | undefined;
    expect(gitBlock?.repo_root).not.toBe('');
    expect(gitBlock?.diff_ref).toMatch(/^evidence\/diffs\/evt_.+\.diff$/);
    expect(existsSync(path.join(dir, gitBlock?.diff_ref ?? ''))).toBe(true);
    const diff = readFileSync(path.join(dir, gitBlock?.diff_ref ?? ''), 'utf8');
    expect(diff).toContain('app.txt');
    expect(diff).toContain('geaendert durch KI');

    // session.md liest sich als deutsche Timeline
    const md = readFileSync(path.join(dir, 'session.md'), 'utf8');
    expect(md).toContain('## Timeline');
    expect(md).toContain('Session gestartet');
    expect(md).toContain('User-Prompt eingereicht');
    expect(md).toContain('Tool ausgeführt: Edit');
    expect(md).toContain('Von AuditWall gesperrt');
    // rm -rf / löst mehrere Regeln aus (Root-Löschung + Massenlöschung außerhalb
    // des Workspace) — die Risikozeile listet daher ggf. mehrere Signale.
    expect(md).toMatch(/kritisch \([^)]*destructive-rm-rf-root/);
    expect(md).toContain('Hash-Kette: gültig');

    // verify = gültig (vollständige, verifizierbare Akte)
    t.stdoutLines.length = 0;
    expect(await run(t, ['verify', SID])).toBe(0);
    const verifyOut = stdoutText(t);
    expect(verifyOut).toContain('Hash-Kette: gültig');
    expect(verifyOut).toContain('Ergebnis: GÜLTIG');
  });
});
