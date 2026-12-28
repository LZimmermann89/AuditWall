/**
 * Tests für den Hook-Runner `auditwall hook`:
 *   - normalisiert Claude-Hook-JSON und protokolliert über die Ingest-Pipeline,
 *   - PreToolUse: block → deny, ask → ask (Entscheidungsausgabe auf stdout),
 *   - policy.decision-Event + Zeile in policy-decisions.jsonl,
 *   - FAIL-OPEN bei kaputtem/ignoriertem Input (Exit 0, keine Blockade),
 *   - stdout ist ausschließlich der Entscheidungskanal.
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';

import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from '../testing/helpers.js';

let t: TestCtx;
const CWD = '/home/dev/projekt';
const SID = 'hooksession1';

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

describe('hook: Fail-open bei unbrauchbarem Input', () => {
  it('leerer stdin → Exit 0, keine Ausgabe, keine Session', async () => {
    expect(await run(t, ['hook'], '')).toBe(0);
    expect(stdoutText(t)).toBe('');
    expect(listSessions(t.root)).toHaveLength(0);
  });

  it('kaputtes JSON → Exit 0, Hinweis auf stderr, KEINE Blockade auf stdout', async () => {
    expect(await run(t, ['hook'], 'das ist kein json')).toBe(0);
    expect(stdoutText(t)).toBe('');
    expect(stderrText(t)).toContain('kein gültiges JSON');
  });

  it('nicht abgebildetes Claude-Event (PreCompact) → Exit 0, keine Session', async () => {
    expect(await run(t, ['hook'], payload({ hook_event_name: 'PreCompact' }))).toBe(0);
    expect(stdoutText(t)).toBe('');
    expect(listSessions(t.root)).toHaveLength(0);
  });
});

describe('hook: Protokollierung ohne Eingriff', () => {
  it('SessionStart legt eine Session an, ohne etwas auf stdout zu schreiben', async () => {
    expect(
      await run(t, ['hook'], payload({ hook_event_name: 'SessionStart', model: 'claude-opus-4' })),
    ).toBe(0);
    // stdout ist der Entscheidungskanal — bei reinem Logging bleibt er leer.
    expect(stdoutText(t)).toBe('');
    const dir = onlySessionDir();
    const evs = events(dir);
    expect(evs[0]?.['event_type']).toBe('session.start');
    expect((evs[0]?.['agent'] as { name: string }).name).toBe('claude-code');
  });

  it('UserPromptSubmit protokolliert den Prompt (redigiert Secrets)', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    const secret = 'AKIAABCDEFGHIJKLMNOP';
    await run(
      t,
      ['hook'],
      payload({ hook_event_name: 'UserPromptSubmit', prompt: `Deploy mit ${secret}` }),
    );
    const dir = onlySessionDir();
    const roh = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(roh).not.toContain(secret);
    expect(roh).toContain('[REDACTED:aws-access-key-id]');
  });
});

describe('hook: Policy Engine (PreToolUse)', () => {
  it('fail-closed: >32 KB Padding vor rm -rf / wird nicht still erlaubt, sondern ask (Regression: Eingabe-Cap-Bypass)', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    t.stdoutLines.length = 0;

    // Der gefährliche Teil (rm -rf /) steht HINTER der 32-KB-Kappungsgrenze und
    // wird von der Policy nicht mehr gesehen — die Kürzung muss zu ask führen.
    const command = `: '${'A'.repeat(33000)}' ; rm -rf /`;
    expect(
      await run(
        t,
        ['hook'],
        payload({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command } }),
      ),
    ).toBe(0);

    const parsed = JSON.parse(stdoutText(t)) as {
      hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string };
    };
    expect(parsed.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(parsed.hookSpecificOutput.permissionDecisionReason).toContain('input-truncated');
  });

  it('blockiert rm -rf / mit deny-Entscheidung + policy.decision-Event + jsonl-Zeile', async () => {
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

    // Entscheidungsausgabe: genau EINE Zeile mit deny + Begründung.
    const out = stdoutText(t);
    const parsed = JSON.parse(out) as {
      hookSpecificOutput: {
        hookEventName: string;
        permissionDecision: string;
        permissionDecisionReason: string;
      };
    };
    expect(parsed.hookSpecificOutput.hookEventName).toBe('PreToolUse');
    expect(parsed.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(parsed.hookSpecificOutput.permissionDecisionReason).toContain('block-rm-rf-root');

    const dir = onlySessionDir();
    const evs = events(dir);
    const toolPre = evs.find((e) => e['event_type'] === 'tool.pre');
    expect((toolPre?.['risk'] as { level: string }).level).toBe('critical');
    const decision = evs.find((e) => e['event_type'] === 'policy.decision');
    expect(decision).toBeDefined();
    expect((decision?.['risk'] as { signals: string[] }).signals).toContain(
      'destructive-rm-rf-root',
    );
    // Begründung ist statischer deutscher Text — NICHT redigiert.
    expect((decision?.['explanation'] as { summary: string }).summary).toContain(
      'block-rm-rf-root',
    );

    const jsonl = readFileSync(path.join(dir, 'policy-decisions.jsonl'), 'utf8').trim();
    const zeile = JSON.parse(jsonl) as { aktion: string; command_redacted: string };
    expect(zeile.aktion).toBe('block');
    expect(zeile.command_redacted).toBe('rm -rf /');
  });

  it('eskaliert git push als ask-Entscheidung', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    t.stdoutLines.length = 0;
    await run(
      t,
      ['hook'],
      payload({
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command: 'git push origin main' },
      }),
    );
    const parsed = JSON.parse(stdoutText(t)) as {
      hookSpecificOutput: { permissionDecision: string };
    };
    expect(parsed.hookSpecificOutput.permissionDecision).toBe('ask');
  });

  it('lässt ein harmloses Kommando durch (kein stdout), protokolliert aber die allow-Entscheidung', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    t.stdoutLines.length = 0;
    await run(
      t,
      ['hook'],
      payload({
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command: 'npm test' },
      }),
    );
    // Kein Eingriff → leerer Entscheidungskanal.
    expect(stdoutText(t)).toBe('');
    const dir = onlySessionDir();
    const decision = events(dir).find((e) => e['event_type'] === 'policy.decision');
    expect((decision?.['risk'] as { level: string }).level).toBe('none');
    const jsonl = readFileSync(path.join(dir, 'policy-decisions.jsonl'), 'utf8').trim();
    expect(JSON.parse(jsonl).aktion).toBe('allow');
  });

  it('blockiert erkannte Secrets NICHT über PreToolUse, sondern nur Kommando-Regeln (Side-Effect-Grenze)', async () => {
    // Ein Secret im tool_input löst KEINE PreToolUse-Blockade aus (Output-Regeln
    // wirken erst nachgelagert) — hier: harmloses Kommando bleibt allow.
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    t.stdoutLines.length = 0;
    await run(
      t,
      ['hook'],
      payload({
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command: 'echo hallo' },
      }),
    );
    expect(stdoutText(t)).toBe('');
  });
});

describe('hook: Output-Policy (PostToolUse, Regression: nicht verdrahtet)', () => {
  it('protokolliert eine block-Entscheidung für ein Secret im Tool-OUTPUT (ohne stdout-Eingriff)', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    t.stdoutLines.length = 0;

    const secret = 'AKIAABCDEFGHIJKLMNOP';
    expect(
      await run(
        t,
        ['hook'],
        payload({
          hook_event_name: 'PostToolUse',
          tool_name: 'Bash',
          tool_input: { command: 'printenv' },
          tool_response: { stdout: `AWS_ACCESS_KEY_ID=${secret}\n`, exit_code: 0 },
        }),
      ),
    ).toBe(0);

    // Nachgelagert: KEINE Ausgabe auf dem Entscheidungskanal (Seiteneffekt
    // bereits eingetreten).
    expect(stdoutText(t)).toBe('');

    const dir = onlySessionDir();
    const evs = events(dir);
    const decision = evs.find((e) => e['event_type'] === 'policy.decision');
    expect(decision).toBeDefined();
    expect((decision?.['risk'] as { signals: string[] }).signals).toContain('secret-in-output');
    // Das tool.post-Event trägt jetzt ein Risiko (früher: risk=none).
    const post = evs.find((e) => e['event_type'] === 'tool.post');
    expect(['high', 'critical']).toContain((post?.['risk'] as { level: string }).level);

    const jsonl = readFileSync(path.join(dir, 'policy-decisions.jsonl'), 'utf8').trim();
    expect(JSON.parse(jsonl).aktion).toBe('block');
    // Der Rohschlüssel steht nirgends im Klartext (Redaktion griff).
    expect(readFileSync(path.join(dir, 'events.jsonl'), 'utf8')).not.toContain(secret);
  });
});

describe('hook: durabler Lücken-Marker bei Protokollierungsfehler (Regression)', () => {
  it('vermerkt eine verworfene block-Entscheidung durable, statt sie spurlos zu verlieren', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    // Session finalisieren — danach lehnt die Pipeline Nachzügler-Events ab
    // (deterministischer Protokollierungsfehler).
    await run(t, ['hook'], payload({ hook_event_name: 'SessionEnd' }));
    t.stdoutLines.length = 0;

    // Nachzügler mit blockierendem Kommando: Die Blockade feuert auf stdout,
    // die Protokollierung schlägt fehl.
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

    // Die bewusste Blockade bleibt bestehen (stdout).
    const parsed = JSON.parse(stdoutText(t)) as {
      hookSpecificOutput: { permissionDecision: string };
    };
    expect(parsed.hookSpecificOutput.permissionDecision).toBe('deny');

    // Durabler Lücken-Marker existiert und benennt die verworfene Blockade.
    const markerPfad = path.join(t.root, '.auditwall', 'dropped-events.jsonl');
    expect(existsSync(markerPfad)).toBe(true);
    const zeile = readFileSync(markerPfad, 'utf8').trim().split('\n').filter(Boolean).at(-1);
    const eintrag = JSON.parse(zeile as string) as {
      event_type: string;
      aktion?: string;
      matched_rule_ids?: string[];
    };
    expect(eintrag.event_type).toBe('tool.pre');
    expect(eintrag.aktion).toBe('block');
    expect(eintrag.matched_rule_ids).toContain('block-rm-rf-root');

    // verify weist die Unvollständigkeit aus — NICHT als GÜLTIG, sondern als
    // UNVOLLSTÄNDIG mit non-zero Exit (Regression: Verdikt ignorierte Marker).
    t.stdoutLines.length = 0;
    const code = await run(t, ['verify', onlySessionDir()]);
    const out = stdoutText(t);
    expect(out).toContain('nicht protokolliert werden');
    expect(out).toContain('Ergebnis: UNVOLLSTÄNDIG');
    expect(out).not.toContain('Ergebnis: GÜLTIG');
    expect(code).toBe(3);
  });
});

describe('hook: Latenz (< 50 ms Median)', () => {
  it('ein kompletter Hook-Durchlauf bleibt im Median deutlich unter 50 ms', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    const N = 25;
    const dauern: number[] = [];
    for (let i = 0; i < N; i += 1) {
      const start = performance.now();
      await run(
        t,
        ['hook'],
        payload({
          hook_event_name: 'PreToolUse',
          tool_name: 'Bash',
          tool_input: { command: `echo lauf-${i}` },
          // Ein echter Ordner: Unter /home sucht macOS erst nach einem Netzlaufwerk.
          cwd: t.root,
        }),
      );
      dauern.push(performance.now() - start);
    }
    dauern.sort((a, b) => a - b);
    const median = dauern[Math.floor(N / 2)] as number;
    expect(median).toBeLessThan(50);
  });
});

describe('hook: tief verschachteltes tool_input (Stapelschutz)', () => {
  it('crasht NICHT, gibt ask aus und loggt das Event trunciert-sicher', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    t.stdoutLines.length = 0;

    // 200000-fach verschachteltes Array — als ROH-String gebaut (kein
    // rekursives JSON.stringify), damit schon der Testaufbau nicht überläuft.
    const depth = 200000;
    const deep = '['.repeat(depth) + '1' + ']'.repeat(depth);
    const raw =
      `{"hook_event_name":"PreToolUse","tool_name":"Bash",` +
      `"tool_input":{"command":"ls","nested":${deep}},` +
      `"cwd":${JSON.stringify(CWD)},"session_id":${JSON.stringify(SID)}}`;

    // Kein Absturz → Exit 0 (fail-open-Prozess).
    expect(await run(t, ['hook'], raw)).toBe(0);

    // Entscheidungskanal: fail-CLOSED ask (input_truncated), kein stiller Durchlass.
    const out = stdoutText(t);
    expect(out).not.toBe('');
    const parsed = JSON.parse(out) as { hookSpecificOutput: { permissionDecision: string } };
    expect(parsed.hookSpecificOutput.permissionDecision).toBe('ask');

    // Das Event wurde dennoch (tiefenbegrenzt) protokolliert.
    const dir = onlySessionDir();
    const roh = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(roh).toContain('tool.pre');
    expect(roh).toContain('zu tief verschachtelt');
  });
});

describe('hook: Timeline der Akte', () => {
  it('entsteht erst am Ende der Sitzung, die Ereignisse stehen sofort in der Akte', async () => {
    const lies = (): string => readFileSync(path.join(onlySessionDir(), 'session.md'), 'utf8');
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    const hinweis = lies();
    await run(
      t,
      ['hook'],
      payload({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' } }),
    );
    await run(t, ['hook'], payload({ hook_event_name: 'Stop', last_assistant_message: 'Fertig' }));
    expect(events(onlySessionDir()).length).toBeGreaterThanOrEqual(3);
    expect(lies()).toBe(hinweis);
    expect(hinweis).toContain('noch nicht abgeschlossen');

    await run(t, ['hook'], payload({ hook_event_name: 'SessionEnd', reason: 'other' }));
    expect(lies()).toContain('Tool-Aufruf geplant: Bash');
    expect(lies()).toContain('Hash-Kette: gültig');
  });
});

describe('hook: tool.post ohne Git-Repo', () => {
  it('protokolliert tool.post fehlerfrei mit leeren Git-Feldern (kein Repo)', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    expect(
      await run(
        t,
        ['hook'],
        payload({
          hook_event_name: 'PostToolUse',
          tool_name: 'Edit',
          tool_input: { file_path: 'a.txt' },
          tool_response: { success: true },
        }),
      ),
    ).toBe(0);
    const dir = onlySessionDir();
    const post = events(dir).find((e) => e['event_type'] === 'tool.post');
    expect(post).toBeDefined();
    const git = post?.['git'] as { repo_root: string; diff_ref: string } | undefined;
    expect(git?.repo_root).toBe('');
    expect(git?.diff_ref).toBe('');
    expect(existsSync(path.join(dir, 'evidence', 'diffs'))).toBe(true);
  });
});
