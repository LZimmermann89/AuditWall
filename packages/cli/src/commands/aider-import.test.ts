/**
 * Tests für `auditwall import-aider <analytics.jsonl>`:
 *   - eine Aider-Analytics-JSONL (cli session / message_send / exit) wird in EINE
 *     Session mit den erwarteten Event-Typen (session.start / assistant.message /
 *     session.end) überführt und ist mit »auditwall verify« gültig (grün),
 *   - agent.name = "aider", Modellkennung aus main_model,
 *   - mehrere »cli session«-Blöcke ergeben mehrere Sessions (Gruppierung),
 *   - nicht abgebildete/inhaltslose Events werden übersprungen,
 *   - fehlende Datei → Bedienungsfehler.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';

import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from '../testing/helpers.js';

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

/** Schreibt eine Analytics-JSONL in den Testkontext und liefert den Pfad. */
function writeJsonl(zeilen: Array<Record<string, unknown>>): string {
  const pfad = path.join(t.root, 'aider-analytics.jsonl');
  writeFileSync(pfad, zeilen.map((z) => JSON.stringify(z)).join('\n') + '\n', 'utf8');
  return pfad;
}

function events(dir: string): Array<Record<string, unknown>> {
  return readFileSync(path.join(dir, 'events.jsonl'), 'utf8')
    .split('\n')
    .filter((z) => z.trim() !== '')
    .map((z) => JSON.parse(z) as Record<string, unknown>);
}

const CLI_SESSION = {
  event: 'cli session',
  properties: { main_model: 'gemini/gemini-2.5-pro', edit_format: 'diff' },
  user_id: 'u1',
  time: 1755100327,
};
const MESSAGE_SEND = {
  event: 'message_send',
  properties: { main_model: 'gemini/gemini-2.5-pro', prompt_tokens: 100, cost: 0.01 },
  user_id: 'u1',
  time: 1755100406,
};
const EXIT = {
  event: 'exit',
  properties: { reason: 'Control-C' },
  user_id: 'u1',
  time: 1755100500,
};

describe('import-aider: eine Session, verify grün', () => {
  it('überführt cli session / message_send / exit in die erwarteten Event-Typen', async () => {
    const pfad = writeJsonl([CLI_SESSION, MESSAGE_SEND, EXIT]);
    expect(await run(t, ['import-aider', pfad])).toBe(0);

    const sessions = listSessions(t.root);
    expect(sessions).toHaveLength(1);
    const dir = (sessions[0] as { sessionDir: string }).sessionDir;
    const evs = events(dir);
    const typen = evs.map((e) => e['event_type']);
    expect(typen).toContain('session.start');
    expect(typen).toContain('assistant.message');
    expect(typen).toContain('session.end');
    // agent.name = "aider", Modell aus main_model übernommen.
    expect((evs[0]?.['agent'] as { name: string; model?: string }).name).toBe('aider');
    expect((evs[0]?.['agent'] as { model?: string }).model).toBe('gemini/gemini-2.5-pro');

    const out = stdoutText(t);
    expect(out).toContain('Aufgenommen:');
    expect(out).toContain('Finalisiert:');
  });

  it('die entstandene Session ist mit »auditwall verify« gültig (grün)', async () => {
    const pfad = writeJsonl([CLI_SESSION, MESSAGE_SEND, EXIT]);
    await run(t, ['import-aider', pfad]);
    const dir = (listSessions(t.root)[0] as { sessionDir: string }).sessionDir;
    expect(await run(t, ['verify', dir])).toBe(0);
  });
});

describe('import-aider: Akte ohne Abschluss', () => {
  it('erzeugt die Timeline auch, wenn das Ende im Log fehlt', async () => {
    await run(t, ['import-aider', writeJsonl([CLI_SESSION, MESSAGE_SEND])]);
    const dir = (listSessions(t.root)[0] as { sessionDir: string }).sessionDir;
    const text = readFileSync(path.join(dir, 'session.md'), 'utf8');
    expect(text).toContain('Session gestartet');
    expect(text).toContain('> Zwischenstand:');
  });
});

describe('import-aider: ehrliche Session-Gruppierung', () => {
  it('zwei »cli session«-Blöcke ergeben zwei Sessions', async () => {
    const pfad = writeJsonl([
      CLI_SESSION,
      MESSAGE_SEND,
      EXIT,
      { ...CLI_SESSION, time: 1755200000 },
      { ...MESSAGE_SEND, time: 1755200100 },
      { ...EXIT, time: 1755200200 },
    ]);
    expect(await run(t, ['import-aider', pfad])).toBe(0);
    expect(listSessions(t.root)).toHaveLength(2);
  });

  it('überspringt nicht abgebildete/inhaltslose Analytics-Events', async () => {
    const pfad = writeJsonl([
      CLI_SESSION,
      { event: 'message_send_starting', properties: {}, user_id: 'u1', time: 1755100400 },
      { event: 'command_undo', properties: {}, user_id: 'u1', time: 1755100401 },
      MESSAGE_SEND,
      EXIT,
    ]);
    expect(await run(t, ['import-aider', pfad])).toBe(0);
    expect(stdoutText(t)).toContain('Übersprungen');
    const dir = (listSessions(t.root)[0] as { sessionDir: string }).sessionDir;
    const typen = events(dir).map((e) => e['event_type']);
    // Nur die drei abgebildeten Lifecycle-Beacons wurden aufgenommen.
    expect(typen.filter((typ) => typ === 'assistant.message')).toHaveLength(1);
  });
});

describe('import-aider: Bedienung', () => {
  it('fehlende Datei → Bedienungsfehler (Exit 2)', async () => {
    expect(await run(t, ['import-aider', path.join(t.root, 'gibt-es-nicht.jsonl')])).toBe(2);
    expect(stderrText(t)).toContain('nicht gefunden');
  });

  it('ohne Pfad → Bedienungsfehler (Exit 2)', async () => {
    expect(await run(t, ['import-aider'])).toBe(2);
    expect(stderrText(t)).toContain('Analytics-JSONL');
  });
});
