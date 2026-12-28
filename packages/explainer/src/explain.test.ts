import { describe, expect, it } from 'vitest';

import { explain } from './explain.js';
import { summarizeDiff } from './diff-summarizer.js';
import { TEMPLATES } from './templates.js';
import { EXPLANATION_SOURCES } from './types.js';
import type { ExplainInput } from './types.js';

const VITEST_STDOUT = [' Test Files  2 passed (2)', '      Tests  12 passed (12)'].join('\n');

const AUTH_DIFF = [
  'diff --git a/src/auth/anmeldung.ts b/src/auth/anmeldung.ts',
  '--- a/src/auth/anmeldung.ts',
  '+++ b/src/auth/anmeldung.ts',
  '@@ -1,2 +1,3 @@',
  '-alt',
  '+neu',
  '+dazu',
].join('\n');

describe('explain (Ende-zu-Ende)', () => {
  it('erklärt einen Testlauf inkl. Test-Zusammenfassung, Exit-Code und Dauer', () => {
    const input: ExplainInput = {
      event_type: 'tool.post',
      tool_name: 'Bash',
      command: 'npm test',
      description: 'Testsuite ausführen',
      exit_code: 0,
      stdout_preview: VITEST_STDOUT,
      duration_ms: 4821,
    };
    const result = explain(input);
    expect(result.summary).toContain('Die KI hat Tests ausgeführt („npm test“).');
    expect(result.summary).toContain('Laut Tool-Beschreibung');
    expect(result.summary).toContain('Exit-Code 0');
    expect(result.summary).toContain('12 Tests bestanden.');
    expect(result.summary).toContain('Dauer laut Zeitmessung: 4821 ms.');
    expect(result.basis).toEqual(
      expect.arrayContaining([
        'tool_input.command',
        'tool_input.description',
        'exit_code',
        'stdout',
        'duration_ms',
      ]),
    );
  });

  it('reichert Datei-Änderungen mit dem Diff-Summarizer an (roher Diff)', () => {
    const input: ExplainInput = {
      event_type: 'tool.post',
      tool_name: 'Edit',
      file_paths: ['src/auth/anmeldung.ts'],
      diff_stats: AUTH_DIFF,
    };
    const result = explain(input);
    expect(result.summary).toContain('bearbeitet');
    expect(result.summary).toContain('1 Datei geändert (+2/-1 Zeilen).');
    expect(result.summary).toContain('sensible Bereiche');
    expect(result.basis).toEqual(expect.arrayContaining(['file_paths', 'tool_name', 'diff']));
  });

  it.each([
    ['read_file', 'Read'],
    ['write_file', 'Write'],
    ['replace', 'Edit'],
    ['apply_patch', 'Edit'],
    ['list_directory', 'LS'],
    ['grep_search', 'Grep'],
    ['google_web_search', 'WebSearch'],
  ])('erklärt %s wie %s', (name, gleich) => {
    const eingabe = { event_type: 'tool.post' as const, file_paths: ['src/a.ts'] };
    const text = (tool_name: string): string =>
      explain({ ...eingabe, tool_name }).summary.replace(tool_name, 'X');
    expect(text(name)).toBe(text(gleich));
    expect(text(name)).not.toBe(text('Unbekannt'));
  });

  it('akzeptiert eine vorberechnete Diff-Zusammenfassung (DiffSummary)', () => {
    const precomputed = summarizeDiff(AUTH_DIFF);
    const result = explain({
      event_type: 'tool.post',
      tool_name: 'Edit',
      file_paths: ['src/auth/anmeldung.ts'],
      diff_stats: precomputed,
    });
    expect(result.summary).toContain(precomputed.summary);
    expect(result.basis).toContain('diff');
  });

  it('ignoriert leere Diffs (kein diff-Beleg ohne erkennbare Änderung)', () => {
    const result = explain({
      event_type: 'tool.post',
      tool_name: 'Edit',
      file_paths: ['a.ts'],
      diff_stats: '',
    });
    expect(result.basis).not.toContain('diff');
  });

  it.each([
    ['tool.pre', 'Die KI hat angefordert, einen Löschbefehl auszuführen („rm -rf /“).'],
    ['approval.requested', 'Die KI hat angefordert, einen Löschbefehl auszuführen („rm -rf /“).'],
    ['approval.blocked', 'Die KI hat angefordert, einen Löschbefehl auszuführen („rm -rf /“).'],
    ['tool.post', 'Die KI hat einen Löschbefehl ausgeführt („rm -rf /“).'],
  ])('%s behauptet eine Ausführung nur mit Beleg', (event_type, erwartet) => {
    expect(explain({ event_type, tool_name: 'Bash', command: 'rm -rf /' }).summary).toBe(erwartet);
  });

  it('nennt bei tool.error keinen vollzogenen Vorgang', () => {
    const eingabe = { tool_name: 'Write', file_paths: ['a.txt'] };
    expect(explain({ event_type: 'tool.error', ...eingabe }).summary).toContain(
      'Die KI hat angefordert, die Datei „a.txt“ zu schreiben',
    );
    expect(explain({ event_type: 'tool.post', ...eingabe }).summary).toContain(
      'Die KI hat die Datei „a.txt“ geschrieben',
    );
  });

  it('weist bei tool.error auf Fehler und stderr-Beleg hin', () => {
    const result = explain({
      event_type: 'tool.error',
      tool_name: 'Bash',
      command: 'node kaputt.mjs',
      exit_code: 1,
      stderr_preview: 'Error: kaputt',
    });
    expect(result.summary).toContain('schlug fehl (Exit-Code 1)');
    expect(result.summary).toContain('Fehlerausgabe (stderr)');
    expect(result.basis).toEqual(
      expect.arrayContaining(['tool_input.command', 'exit_code', 'event_type', 'stderr']),
    );
  });

  it('benennt tool.error auch ohne Exit-Code ehrlich', () => {
    const result = explain({
      event_type: 'tool.error',
      tool_name: 'MysteriösesTool',
    });
    expect(result.summary).toContain('Das Tool meldete einen Fehler (Ereignistyp „tool.error“).');
    expect(result.basis).toContain('event_type');
  });

  it('nutzt die Test-Zusammenfassung nur bei Test-Kommandos', () => {
    const result = explain({
      event_type: 'tool.post',
      tool_name: 'Bash',
      command: 'ls -la',
      stdout_preview: VITEST_STDOUT,
    });
    expect(result.summary).not.toContain('Tests bestanden');
    expect(result.basis).not.toContain('stdout');
  });

  it('ist bei unklarer Testausgabe ehrlich', () => {
    const result = explain({
      event_type: 'tool.post',
      tool_name: 'Bash',
      command: 'npm test',
      exit_code: 2,
      stdout_preview: 'Kompilierung abgebrochen: Syntaxfehler',
    });
    expect(result.summary).toContain('Testausgabe nicht eindeutig interpretierbar (Exit-Code 2)');
  });

  it('liefert für jede Eingabe eine nicht-leere Erklärung mit gültiger basis', () => {
    const inputs: ExplainInput[] = [
      { event_type: 'session.start' },
      { event_type: 'prompt.user' },
      { event_type: 'tool.pre', tool_name: 'Bash', command: 'git push' },
      { event_type: 'tool.post', tool_name: 'Write', file_paths: ['neu.txt'] },
      { event_type: 'approval.blocked' },
      { event_type: 'tool.post', tool_name: 'Bash', command: 'rm -rf dist', exit_code: 0 },
    ];
    for (const input of inputs) {
      const result = explain(input);
      expect(result.summary.length).toBeGreaterThan(0);
      expect(result.basis.length).toBeGreaterThan(0);
      // basis: nur dokumentierte Belegquellen, keine Duplikate
      expect(new Set(result.basis).size).toBe(result.basis.length);
      for (const source of result.basis) {
        expect(EXPLANATION_SOURCES).toContain(source);
      }
    }
  });
});

/**
 * Anti-Gedanken-Assertion:
 * Keine Erklärung darf Motive oder „Gedanken“ der KI behaupten.
 */
describe('explain: keine erfundenen Gedanken (Property über alle Templates)', () => {
  const FORBIDDEN_MIND_WORDS =
    /\b(?:dachte|denkt|wollte|will|glaubte|glaubt|meinte|meint|hoffte|hofft|vermutete|vermutet|beabsichtigte|beabsichtigt|plante|plant|fühlte|fühlt|Absicht|Motiv|Gedanke|Gedanken|Hypothese)\b/iu;

  /** Für jede Regel eine repräsentative Eingabe, die genau diese Regel trifft. */
  const SAMPLES: Record<string, ExplainInput> = {
    'session-resume': { event_type: 'session.start', start_source: 'resume' },
    'session-compact': { event_type: 'session.start', start_source: 'compact' },
    'session-clear': { event_type: 'session.start', start_source: 'clear' },
    'session-fork': { event_type: 'session.start', start_source: 'fork' },
    'session-start': { event_type: 'session.start' },
    'session-end': { event_type: 'session.end' },
    'user-prompt': { event_type: 'prompt.user' },
    'assistant-message': { event_type: 'assistant.message' },
    'test-command': {
      event_type: 'tool.post',
      tool_name: 'Bash',
      command: 'npm test',
      exit_code: 0,
      stdout_preview: VITEST_STDOUT,
      duration_ms: 1200,
    },
    'lint-command': { event_type: 'tool.post', tool_name: 'Bash', command: 'npm run lint' },
    'build-command': { event_type: 'tool.post', tool_name: 'Bash', command: 'npm run build' },
    'install-command': { event_type: 'tool.post', tool_name: 'Bash', command: 'npm install' },
    'git-status': { event_type: 'tool.post', tool_name: 'Bash', command: 'git status' },
    'git-diff': { event_type: 'tool.post', tool_name: 'Bash', command: 'git diff' },
    'git-commit': { event_type: 'tool.post', tool_name: 'Bash', command: 'git commit -m "x"' },
    'git-push': { event_type: 'tool.post', tool_name: 'Bash', command: 'git push origin main' },
    'git-other': { event_type: 'tool.post', tool_name: 'Bash', command: 'git checkout -b zweig' },
    'network-command': {
      event_type: 'tool.post',
      tool_name: 'Bash',
      command: 'curl -fsSL example.com/daten.json',
      exit_code: 0,
    },
    'delete-operation': { event_type: 'tool.post', tool_name: 'Bash', command: 'rm -rf dist' },
    'move-operation': { event_type: 'tool.post', tool_name: 'Bash', command: 'mv alt.txt neu.txt' },
    'file-read': { event_type: 'tool.post', tool_name: 'Read', file_paths: ['src/index.ts'] },
    'file-write': { event_type: 'tool.post', tool_name: 'Write', file_paths: ['README.md'] },
    'file-edit': {
      event_type: 'tool.post',
      tool_name: 'Edit',
      file_paths: ['src/auth/anmeldung.ts'],
      diff_stats: AUTH_DIFF,
    },
    'directory-listing': { event_type: 'tool.post', tool_name: 'Bash', command: 'ls -la' },
    'code-search': { event_type: 'tool.post', tool_name: 'Grep' },
    'shell-command': {
      event_type: 'tool.error',
      tool_name: 'Bash',
      command: 'node skript.mjs',
      exit_code: 1,
      stderr_preview: 'Error',
    },
    fallback: {
      event_type: 'tool.post',
      tool_name: 'SpezialTool',
      description: 'Interne Verarbeitung',
      exit_code: 0,
      stdout_preview: 'ok',
      stderr_preview: 'warnung',
      file_paths: ['x.txt'],
    },
  };

  it('deckt jede Regel mit einer Beispiel-Eingabe ab', () => {
    expect(Object.keys(SAMPLES).sort()).toEqual(TEMPLATES.map((t) => t.id).sort());
  });

  it.each(TEMPLATES.map((t) => [t.id] as const))(
    'Regel „%s“: summary enthält keine Gedanken-/Motiv-Wörter',
    (id) => {
      const template = TEMPLATES.find((t) => t.id === id);
      const sample = SAMPLES[id];
      expect(template).toBeDefined();
      expect(sample).toBeDefined();
      if (template === undefined || sample === undefined) {
        return;
      }
      // Die Beispiel-Eingabe muss die Regel tatsächlich treffen.
      expect(template.matcher(sample)).toBe(true);
      // Weder die reine Regel-Ausgabe noch die angereicherte Erklärung
      // dürfen Gedanken/Motive behaupten.
      expect(template.render(sample).summary).not.toMatch(FORBIDDEN_MIND_WORDS);
      expect(explain(sample).summary).not.toMatch(FORBIDDEN_MIND_WORDS);
      // Dieselbe Aktion ohne Ergebnis: weder ein Gedanke noch eine behauptete Ausführung.
      if (sample.tool_name === undefined) return;
      const geplant = explain({ ...sample, event_type: 'tool.pre' }).summary;
      expect(geplant).toMatch(/^Die KI hat angefordert, /);
      expect(geplant).not.toMatch(FORBIDDEN_MIND_WORDS);
    },
  );
});
