/**
 * Tests für die Validierung des Rohformats von `auditwall ingest`.
 */

import { describe, expect, it } from 'vitest';

import { CliError } from './context.js';
import { parseRawIngestEvent } from './raw-event.js';

describe('parseRawIngestEvent', () => {
  it('akzeptiert ein minimales Event', () => {
    const event = parseRawIngestEvent({ event_type: 'session.start' });
    expect(event.event_type).toBe('session.start');
  });

  it('akzeptiert prompt als String und als Objekt', () => {
    expect(parseRawIngestEvent({ event_type: 'prompt.user', prompt: 'hallo' }).prompt_text).toBe(
      'hallo',
    );
    expect(
      parseRawIngestEvent({ event_type: 'prompt.user', prompt: { text: 'hallo' } }).prompt_text,
    ).toBe('hallo');
  });

  it('akzeptiert reasoning (Modell-Ausgabe) als String und als Objekt bei assistant.reasoning', () => {
    expect(
      parseRawIngestEvent({ event_type: 'assistant.reasoning', reasoning: 'ich denke laut' })
        .reasoning_text,
    ).toBe('ich denke laut');
    expect(
      parseRawIngestEvent({
        event_type: 'assistant.reasoning',
        reasoning: { text: 'ich denke laut' },
      }).reasoning_text,
    ).toBe('ich denke laut');
  });

  it('normalisiert tool, git und risk vollständig', () => {
    const event = parseRawIngestEvent({
      event_type: 'tool.post',
      agent: { name: 'claude-code' },
      session_id: 's1',
      turn_id: 't1',
      transcript_path: '/pfad/t.jsonl',
      cwd: '/tmp',
      observed_at: '2026-07-06T10:00:00.000Z',
      duration_ms: 12,
      tool: { name: 'Bash', input: { command: 'ls' }, response: { exit_code: 0 } },
      git: { repo_root: '/tmp', branch: 'main' },
      risk: { score: 2, level: 'low', signals: ['x'] },
      unbekanntes_feld: 'wird ignoriert',
    });
    expect(event.tool?.name).toBe('Bash');
    expect(event.git?.branch).toBe('main');
    expect(event.risk?.level).toBe('low');
    expect(event.duration_ms).toBe(12);
  });

  it.each([
    [null, /JSON-Objekt/],
    [{}, /Pflichtfeld »event_type«/],
    [{ event_type: 'quatsch' }, /unbekannter event_type/],
    [{ event_type: 'tool.post', tool: { name: '' } }, /»tool.name« ist Pflicht/],
    [{ event_type: 'tool.post', tool: 'Bash' }, /»tool« muss ein Objekt/],
    [{ event_type: 'session.start', agent: 'claude' }, /»agent« muss ein Objekt/],
    [{ event_type: 'session.start', agent: { name: 5 } }, /»name« muss ein String/],
    [{ event_type: 'session.start', observed_at: 'gestern' }, /ISO 8601/],
    [{ event_type: 'session.start', duration_ms: -1 }, /ganze Zahl/],
    [{ event_type: 'session.start', duration_ms: 1.5 }, /ganze Zahl/],
    [{ event_type: 'tool.post', prompt: 'hi' }, /nur bei event_type »prompt.user«/],
    [{ event_type: 'tool.post', message: 'hi' }, /nur bei event_type »assistant.message«/],
    [{ event_type: 'tool.post', reasoning: 'hi' }, /nur bei event_type »assistant.reasoning«/],
    [{ event_type: 'prompt.user', prompt: 42 }, /String oder ein Objekt/],
    [{ event_type: 'session.start', git: 'main' }, /»git« muss ein Objekt/],
    [{ event_type: 'session.start', git: { branch: 7 } }, /»git.branch« muss ein String/],
    [{ event_type: 'session.start', risk: 'hoch' }, /»risk« muss ein Objekt/],
    [{ event_type: 'session.start', risk: { score: -1, level: 'low', signals: [] } }, /Zahl ≥ 0/],
    [{ event_type: 'session.start', risk: { score: 1, level: 'mega', signals: [] } }, /risk.level/],
    [
      { event_type: 'session.start', risk: { score: 1, level: 'low', signals: [7] } },
      /Array aus Strings/,
    ],
  ])('lehnt ungültige Eingaben ab (%#)', (eingabe, muster) => {
    expect(() => parseRawIngestEvent(eingabe)).toThrowError(CliError);
    expect(() => parseRawIngestEvent(eingabe)).toThrowError(muster);
  });
});
