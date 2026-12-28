import {
  newEventId,
  SCHEMA_VERSION,
  type AuditEvent,
  type JsonValue,
} from '@auditwall/audit-store';
import { describe, expect, it } from 'vitest';

import {
  buildPlainLanguageSteps,
  extractDateipfade,
  extractKommando,
  extractMcpServer,
  extractZielpfad,
  risikoKlartext,
  signalKlartext,
  summarizeActivity,
} from './report-model.js';

describe('signalKlartext', () => {
  it('übersetzt ein bekanntes Signal in einen verständlichen Satz', () => {
    const satz = signalKlartext('destructive-mass-delete');
    expect(satz).toContain('gelöscht');
    // Das rohe Kürzel darf NICHT die (einzige) Ausgabe sein.
    expect(satz).not.toBe('destructive-mass-delete');
    expect(satz).not.toContain('destructive-mass-delete');
  });

  it('übersetzt Präfix-Signale (secret-fund:, multiple-rules:, bereich:)', () => {
    expect(signalKlartext('secret-fund:aws-access-key')).toContain('unkenntlich');
    expect(signalKlartext('multiple-rules:3')).toContain('mehrere');
    expect(signalKlartext('bereich:payment')).toMatch(/Bezahlen|Geld/);
    expect(signalKlartext('bereich:auth')).toMatch(/Anmeldung|Zugang/);
  });

  it('nutzt Familien-Fallbacks für noch nicht einzeln erfasste Kürzel', () => {
    expect(signalKlartext('destructive-something-new')).toContain('zerstören');
    expect(signalKlartext('git-something-new')).toContain('Git');
  });

  it('liefert für unbekannte Signale den neutralen Fallback, nie das rohe Kürzel', () => {
    const roh = 'voellig-unbekanntes-signal-xyz';
    const satz = signalKlartext(roh);
    expect(satz).toBe('Diese Aktion wurde als riskant eingestuft.');
    expect(satz).not.toContain(roh);
  });

  it('ist deterministisch (gleiche Eingabe → gleiche Ausgabe)', () => {
    expect(signalKlartext('network-command')).toBe(signalKlartext('network-command'));
  });
});

describe('risikoKlartext', () => {
  it('fasst mehrere Signale zu einem Absatz zusammen und dedupliziert gleiche Sätze', () => {
    // 'network-command' und der Alias 'netzwerk' ergeben denselben Satz → nur einmal.
    const text = risikoKlartext(['network-command', 'netzwerk']);
    const treffer = text.match(/ins Internet/g) ?? [];
    expect(treffer).toHaveLength(1);
  });

  it('übersetzt bekannte und unbekannte Signale gemeinsam', () => {
    const text = risikoKlartext(['destructive-mass-delete', 'ganz-unbekannt']);
    expect(text).toContain('gelöscht');
    expect(text).toContain('Diese Aktion wurde als riskant eingestuft.');
  });

  it('leere Signalliste → neutraler Fallback', () => {
    expect(risikoKlartext([])).toBe('Diese Aktion wurde als riskant eingestuft.');
  });
});

describe('buildPlainLanguageSteps', () => {
  it('leere Sitzung → genau ein erklärender Satz (kein Absturz)', () => {
    const steps = buildPlainLanguageSteps([], summarizeActivity([]), 0);
    expect(steps).toHaveLength(1);
    expect(steps[0]).toContain('keine Ereignisse');
  });
});

describe('Werkzeuge anderer Agenten', () => {
  function ergebnis(name: string, eingabe: JsonValue): AuditEvent {
    return {
      schema_version: SCHEMA_VERSION,
      event_id: newEventId(),
      event_type: 'tool.post',
      agent: { name: 'x', version: '1', model: 'm' },
      session: { session_id: 's', cwd: '/p' },
      time: { observed_at: '2026-12-26T12:00:00.000Z' },
      tool: { name, input_redacted: eingabe, response_redacted: {} },
      risk: { score: 0, level: 'none', signals: [] },
      explanation: { summary: 'x', basis: [] },
      integrity: { event_hash: 'x', prev_event_hash: 'x' },
    };
  }
  const patch = '*** Begin Patch\n*** Update File: a.ts\n*** Add File: b.ts\n*** End Patch';

  it('zählt Dateien und Kommandos von Gemini CLI und Codex', () => {
    const summe = summarizeActivity([
      ergebnis('write_file', { file_path: 'a', content: 'x' }),
      ergebnis('replace', { file_path: 'b' }),
      ergebnis('apply_patch', { command: patch }),
      ergebnis('run_shell_command', { command: 'npm test' }),
      ergebnis('read_file', { file_path: 'c' }),
    ]);
    expect(summe).toMatchObject({ toolCalls: 5, filesChanged: 4, commandsRun: 1 });
  });

  it('liest Dateien, Kommando, Ziel und MCP-Server aus der Akte', () => {
    expect(extractDateipfade(ergebnis('apply_patch', { command: patch }))).toEqual([
      'a.ts',
      'b.ts',
    ]);
    expect(extractKommando(ergebnis('apply_patch', { command: patch }))).toBeUndefined();
    expect(extractKommando(ergebnis('run_shell_command', { command: 'ls' }))).toBe('ls');
    expect(extractZielpfad(ergebnis('list_directory', { dir_path: 'src' }))).toBe('src');
    expect(extractDateipfade(ergebnis('list_directory', { dir_path: 'src' }))).toEqual([]);
    expect(extractMcpServer(ergebnis('mcp_db_query', {}))).toBe('db');
    expect(extractMcpServer(ergebnis('mcp__db__query', {}))).toBe('db');
    expect(extractMcpServer(ergebnis('Bash', {}))).toBeUndefined();
  });
});
