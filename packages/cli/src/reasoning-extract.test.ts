/**
 * Tests für die belegbare Reasoning-Extraktion aus Claude-JSONL-Transkripten.
 *
 * Kernpunkte: Extrahiert wird NUR vom Modell ausgegebener
 * `thinking`-Text (Modell-Ausgabe). Der aktuelle Regelfall — leeres `thinking`
 * bei nur vorhandener `signature` (display:"omitted") — liefert NICHTS (KEIN
 * PHANTOM). Fehlt/kaputt → kein Absturz, `undefined`.
 */

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { extractLatestClaudeReasoning } from './reasoning-extract.js';

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(path.join(os.tmpdir(), 'auditwall-reasoning-'));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

/** Schreibt eine JSONL-Datei aus vorgefertigten Zeilen-Objekten und liefert den Pfad. */
function writeTranscript(name: string, lines: unknown[]): string {
  const pfad = path.join(dir, name);
  writeFileSync(pfad, lines.map((l) => JSON.stringify(l)).join('\n'), 'utf8');
  return pfad;
}

function assistant(content: unknown[]): Record<string, unknown> {
  return { type: 'assistant', uuid: 'u', message: { role: 'assistant', content } };
}

describe('extractLatestClaudeReasoning', () => {
  it('extrahiert den nicht-leeren thinking-Text des jüngsten Assistant-Eintrags', () => {
    const pfad = writeTranscript('t.jsonl', [
      { type: 'user', message: { role: 'user', content: 'hi' } },
      assistant([
        { type: 'thinking', thinking: 'Ich prüfe zuerst die Tests.', signature: 'sig-xyz' },
        { type: 'text', text: 'Ich führe die Tests aus.' },
      ]),
    ]);
    expect(extractLatestClaudeReasoning(pfad)).toBe('Ich prüfe zuerst die Tests.');
  });

  it('fasst mehrere thinking-Blöcke eines Eintrags zusammen', () => {
    const pfad = writeTranscript('t.jsonl', [
      assistant([
        { type: 'thinking', thinking: 'Teil eins.', signature: 's1' },
        { type: 'thinking', thinking: 'Teil zwei.', signature: 's2' },
        { type: 'text', text: 'Antwort.' },
      ]),
    ]);
    expect(extractLatestClaudeReasoning(pfad)).toBe('Teil eins.\n\nTeil zwei.');
  });

  it('KEIN PHANTOM: display:"omitted" (thinking leer, nur signature) → undefined', () => {
    const pfad = writeTranscript('t.jsonl', [
      assistant([
        { type: 'thinking', thinking: '', signature: 'a'.repeat(624) },
        { type: 'text', text: 'Sichtbare Antwort.' },
      ]),
    ]);
    expect(extractLatestClaudeReasoning(pfad)).toBeUndefined();
  });

  it('nimmt NIE die signature als Reasoning (auch ohne thinking-Feld)', () => {
    const pfad = writeTranscript('t.jsonl', [
      assistant([
        { type: 'thinking', signature: 'geheime-opake-signatur' },
        { type: 'text', text: 'Antwort.' },
      ]),
    ]);
    const ergebnis = extractLatestClaudeReasoning(pfad);
    expect(ergebnis).toBeUndefined();
  });

  it('wählt den JÜNGSTEN Assistant-Eintrag (nicht einen älteren)', () => {
    const pfad = writeTranscript('t.jsonl', [
      assistant([{ type: 'thinking', thinking: 'ALT: erster Turn.', signature: 's' }]),
      { type: 'user', message: { role: 'user', content: 'weiter' } },
      assistant([
        { type: 'thinking', thinking: 'NEU: zweiter Turn.', signature: 's' },
        { type: 'text', text: 'ok' },
      ]),
    ]);
    expect(extractLatestClaudeReasoning(pfad)).toBe('NEU: zweiter Turn.');
  });

  it('steigt NICHT in ältere Einträge ab, wenn der jüngste kein Reasoning hat', () => {
    const pfad = writeTranscript('t.jsonl', [
      assistant([{ type: 'thinking', thinking: 'Altes Reasoning.', signature: 's' }]),
      assistant([{ type: 'text', text: 'Nur Text, kein thinking.' }]),
    ]);
    expect(extractLatestClaudeReasoning(pfad)).toBeUndefined();
  });

  it('überspringt nachfolgende Nicht-Assistant-Zeilen und findet den Assistant-Eintrag', () => {
    const pfad = writeTranscript('t.jsonl', [
      assistant([
        { type: 'thinking', thinking: 'Reasoning vor Snapshot.', signature: 's' },
        { type: 'text', text: 'ok' },
      ]),
      { type: 'file-history-snapshot', snapshot: {} },
      { type: 'queue-operation', op: 'x' },
    ]);
    expect(extractLatestClaudeReasoning(pfad)).toBe('Reasoning vor Snapshot.');
  });

  it('überspringt kaputte JSON-Zeilen, ohne zu werfen', () => {
    const pfad = path.join(dir, 't.jsonl');
    writeFileSync(
      pfad,
      [
        '{kaputt',
        JSON.stringify(assistant([{ type: 'thinking', thinking: 'gut', signature: 's' }])),
      ].join('\n'),
      'utf8',
    );
    expect(extractLatestClaudeReasoning(pfad)).toBe('gut');
  });

  it('fehlende Datei → undefined (kein Absturz)', () => {
    expect(extractLatestClaudeReasoning(path.join(dir, 'gibt-es-nicht.jsonl'))).toBeUndefined();
  });

  it('leerer/fehlender Pfad → undefined', () => {
    expect(extractLatestClaudeReasoning('')).toBeUndefined();
    expect(extractLatestClaudeReasoning('   ')).toBeUndefined();
  });

  it('leere Datei → undefined', () => {
    const pfad = path.join(dir, 'leer.jsonl');
    writeFileSync(pfad, '', 'utf8');
    expect(extractLatestClaudeReasoning(pfad)).toBeUndefined();
  });

  it('deckelt sehr langen thinking-Text', () => {
    const lang = 'x'.repeat(5000);
    const pfad = writeTranscript('t.jsonl', [
      assistant([{ type: 'thinking', thinking: lang, signature: 's' }]),
    ]);
    const ergebnis = extractLatestClaudeReasoning(pfad, { maxChars: 1000 });
    expect(ergebnis).toBeDefined();
    expect((ergebnis as string).startsWith('x'.repeat(1000))).toBe(true);
    expect(ergebnis as string).toContain('[gekürzt für Audit-Erfassung]');
  });
});
