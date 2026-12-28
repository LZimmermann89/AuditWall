/**
 * Tests für die additive, Reasoning-Erfassung im Hook-Runner
 * (`auditwall hook`, Feature B):
 *   - Claude-Stop mit thinking-Block im Transkript → zusätzliches
 *     `assistant.reasoning`-Event, REDIGIERT und (Modell-Ausgabe),
 *   - Secrets im Reasoning werden redigiert (nie Rohtext gespeichert),
 *   - display:"omitted" (leeres thinking) → KEIN assistant.reasoning (KEIN PHANTOM),
 *   - fehlendes/kaputtes Transkript → kein Absturz, Bestandsverhalten unverändert.
 *
 * Das bestehende Hook-Bestandsverhalten (hook.test.ts u. a.) bleibt unberührt.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';

import { makeTestCtx, run, type TestCtx } from '../testing/helpers.js';

let t: TestCtx;
const CWD = '/home/dev/projekt';
const SID = 'reasoningsession1';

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

/** Schreibt ein Claude-JSONL-Transkript in den Test-Root und liefert den Pfad. */
function writeTranscript(name: string, contentBlocks: unknown[]): string {
  const pfad = path.join(t.root, name);
  const lines = [
    JSON.stringify({ type: 'user', message: { role: 'user', content: 'hi' } }),
    JSON.stringify({
      type: 'assistant',
      uuid: 'u1',
      message: { role: 'assistant', content: contentBlocks },
    }),
  ];
  writeFileSync(pfad, lines.join('\n'), 'utf8');
  return pfad;
}

describe('hook: Reasoning-Erfassung (Claude, additiv, ehrlich)', () => {
  it('hängt bei Stop mit thinking-Block ein redigiertes assistant.reasoning-Event an', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart', model: 'claude-opus-4' }));
    const transcript = writeTranscript('transcript-1.jsonl', [
      { type: 'thinking', thinking: 'Ich prüfe zuerst die Tests, dann den Build.', signature: 's' },
      { type: 'text', text: 'Ich führe die Tests aus.' },
    ]);

    expect(
      await run(
        t,
        ['hook'],
        payload({
          hook_event_name: 'Stop',
          last_assistant_message: 'Ich führe die Tests aus.',
          transcript_path: transcript,
        }),
      ),
    ).toBe(0);

    const dir = onlySessionDir();
    const evs = events(dir);
    const message = evs.find((e) => e['event_type'] === 'assistant.message');
    const reasoning = evs.find((e) => e['event_type'] === 'assistant.reasoning');
    expect(message).toBeDefined();
    expect(reasoning).toBeDefined();
    // Der reasoning-Block trägt den REDIGIERTEN Text (Modell-Ausgabe).
    expect((reasoning?.['reasoning'] as { text_redacted: string }).text_redacted).toBe(
      'Ich prüfe zuerst die Tests, dann den Build.',
    );
    // Kein message-Block am reasoning-Event (Schema-Kopplung).
    expect(reasoning?.['message']).toBeUndefined();
  });

  it('redigiert Secrets im ausgegebenen Reasoning (nie Rohtext gespeichert)', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    const secret = 'AKIAABCDEFGHIJKLMNOP';
    const transcript = writeTranscript('transcript-2.jsonl', [
      {
        type: 'thinking',
        thinking: `Ich nutze den Schlüssel ${secret} zum Deploy.`,
        signature: 's',
      },
      { type: 'text', text: 'Erledigt.' },
    ]);

    await run(
      t,
      ['hook'],
      payload({
        hook_event_name: 'Stop',
        last_assistant_message: 'Erledigt.',
        transcript_path: transcript,
      }),
    );

    const dir = onlySessionDir();
    const roh = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(roh).not.toContain(secret);
    expect(roh).toContain('[REDACTED:aws-access-key-id]');
    // Der reasoning-Text ist redigiert vorhanden.
    const reasoning = events(dir).find((e) => e['event_type'] === 'assistant.reasoning');
    expect((reasoning?.['reasoning'] as { text_redacted: string }).text_redacted).toContain(
      '[REDACTED:aws-access-key-id]',
    );
  });

  it('KEIN PHANTOM: leeres thinking (display:"omitted") erzeugt kein assistant.reasoning', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    const transcript = writeTranscript('transcript-3.jsonl', [
      { type: 'thinking', thinking: '', signature: 'a'.repeat(624) },
      { type: 'text', text: 'Antwort.' },
    ]);

    await run(
      t,
      ['hook'],
      payload({
        hook_event_name: 'Stop',
        last_assistant_message: 'Antwort.',
        transcript_path: transcript,
      }),
    );

    const dir = onlySessionDir();
    const evs = events(dir);
    expect(evs.find((e) => e['event_type'] === 'assistant.message')).toBeDefined();
    expect(evs.find((e) => e['event_type'] === 'assistant.reasoning')).toBeUndefined();
    // Die opake Signatur landet nirgends als Reasoning.
    expect(readFileSync(path.join(dir, 'events.jsonl'), 'utf8')).not.toContain('a'.repeat(624));
  });

  it('fehlendes Transkript → kein Absturz, assistant.message bleibt, kein reasoning', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    expect(
      await run(
        t,
        ['hook'],
        payload({
          hook_event_name: 'Stop',
          last_assistant_message: 'Fertig.',
          transcript_path: path.join(t.root, 'gibt-es-nicht.jsonl'),
        }),
      ),
    ).toBe(0);
    const dir = onlySessionDir();
    const evs = events(dir);
    expect(evs.find((e) => e['event_type'] === 'assistant.message')).toBeDefined();
    expect(evs.find((e) => e['event_type'] === 'assistant.reasoning')).toBeUndefined();
  });

  it('Stop ganz ohne transcript_path → nur assistant.message, kein reasoning', async () => {
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart' }));
    await run(t, ['hook'], payload({ hook_event_name: 'Stop', last_assistant_message: 'Fertig.' }));
    const dir = onlySessionDir();
    const evs = events(dir);
    expect(evs.find((e) => e['event_type'] === 'assistant.message')).toBeDefined();
    expect(evs.find((e) => e['event_type'] === 'assistant.reasoning')).toBeUndefined();
  });

  it('MessageDisplay + Stop im selben Turn → GENAU EIN assistant.reasoning (kein Doppel)', async () => {
    // Regression: MessageDisplay UND Stop mappen beide auf assistant.message und
    // tragen beide transcript_path. Ohne Ursprungs-Gate (nur Stop) hinge pro Turn
    // MEHR ALS EIN assistant.reasoning an (Blähung, falscher „mehrfaches Reasoning"-
    // Eindruck). Erwartet: zwei assistant.message-Events, aber genau EIN reasoning.
    await run(t, ['hook'], payload({ hook_event_name: 'SessionStart', model: 'claude-opus-4' }));
    const transcript = writeTranscript('transcript-turn.jsonl', [
      { type: 'thinking', thinking: 'Ich prüfe zuerst die Tests, dann den Build.', signature: 's' },
      { type: 'text', text: 'Ich führe die Tests aus.' },
    ]);

    // Anzeige der Antwort (MessageDisplay) — darf KEIN reasoning auslösen.
    expect(
      await run(
        t,
        ['hook'],
        payload({
          hook_event_name: 'MessageDisplay',
          prompt_id: 'turn-1',
          message: 'Ich führe die Tests aus.',
          transcript_path: transcript,
        }),
      ),
    ).toBe(0);
    // Turn-Ende (Stop) — hier (und NUR hier) wird das Reasoning genau einmal erfasst.
    expect(
      await run(
        t,
        ['hook'],
        payload({
          hook_event_name: 'Stop',
          prompt_id: 'turn-1',
          last_assistant_message: 'Ich führe die Tests aus.',
          transcript_path: transcript,
        }),
      ),
    ).toBe(0);

    const dir = onlySessionDir();
    const evs = events(dir);
    const messages = evs.filter((e) => e['event_type'] === 'assistant.message');
    const reasonings = evs.filter((e) => e['event_type'] === 'assistant.reasoning');
    expect(messages).toHaveLength(2);
    expect(reasonings).toHaveLength(1);
    expect((reasonings[0]?.['reasoning'] as { text_redacted: string }).text_redacted).toBe(
      'Ich prüfe zuerst die Tests, dann den Build.',
    );
  });
});
