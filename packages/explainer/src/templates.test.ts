import { describe, expect, it } from 'vitest';

import { TEMPLATES, findTemplate } from './templates.js';
import type { ExplainInput } from './types.js';

/** Kürzel für ein tool.post-Event mit Overrides. */
function toolPost(overrides: Partial<ExplainInput> = {}): ExplainInput {
  return { event_type: 'tool.post', tool_name: 'Bash', ...overrides };
}

function idFor(input: ExplainInput): string {
  return findTemplate(input).id;
}

describe('Regelwerk: Struktur', () => {
  it('hat eindeutige Regel-IDs', () => {
    const ids = TEMPLATES.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('hat die dokumentierte Regel-Reihenfolge (Kontrakt)', () => {
    expect(TEMPLATES.map((t) => t.id)).toEqual([
      'session-resume',
      'session-compact',
      'session-clear',
      'session-fork',
      'session-start',
      'session-end',
      'user-prompt',
      'assistant-message',
      'test-command',
      'lint-command',
      'build-command',
      'install-command',
      'git-status',
      'git-diff',
      'git-commit',
      'git-push',
      'git-other',
      'network-command',
      'delete-operation',
      'move-operation',
      'file-read',
      'file-write',
      'file-edit',
      'directory-listing',
      'code-search',
      'shell-command',
      'fallback',
    ]);
  });

  it('endet mit einer Fallback-Regel, die immer passt', () => {
    const last = TEMPLATES[TEMPLATES.length - 1];
    expect(last?.id).toBe('fallback');
    expect(last?.matcher({ event_type: 'irgendwas.unbekanntes' })).toBe(true);
  });
});

describe('Event-Typ-Regeln (Positiv/Negativ)', () => {
  it('nennt den gemeldeten Anlass eines Sitzungsbeginns', () => {
    for (const anlass of ['resume', 'compact', 'clear', 'fork']) {
      expect(idFor({ event_type: 'session.start', start_source: anlass })).toBe(
        `session-${anlass}`,
      );
      expect(idFor({ event_type: 'session.end', start_source: anlass })).toBe('session-end');
    }
    expect(idFor({ event_type: 'session.start', start_source: 'startup' })).toBe('session-start');
  });

  it.each([
    ['session-start', 'session.start'],
    ['session-end', 'session.end'],
    ['user-prompt', 'prompt.user'],
    ['assistant-message', 'assistant.message'],
  ])('%s passt auf %s, aber nicht auf tool.post', (templateId, eventType) => {
    expect(idFor({ event_type: eventType })).toBe(templateId);
    expect(idFor({ event_type: 'tool.post' })).toBe('fallback');
  });
});

describe('test-command', () => {
  it.each([
    'npm test',
    'npm run test:unit -- --watch=false',
    'yarn test',
    'pnpm run test',
    'bun test',
    'npx vitest run',
    'jest --ci',
    'pytest -q tests/',
    'go test ./...',
    'cargo test',
    'cd pkg && npm test',
  ])('positiv: %s', (command) => {
    expect(idFor(toolPost({ command }))).toBe('test-command');
  });

  it.each([
    ['npm run testify', 'shell-command'],
    ['npm install jest', 'install-command'],
    ['echo test', 'shell-command'],
    ['go build ./...', 'build-command'],
  ])('negativ: %s → %s', (command, expected) => {
    expect(idFor(toolPost({ command }))).toBe(expected);
  });

  it('render nennt Kommando und Exit-Code als Belege', () => {
    const result = findTemplate(toolPost({ command: 'npm test', exit_code: 0 })).render(
      toolPost({ command: 'npm test', exit_code: 0 }),
    );
    expect(result.summary).toContain('Tests ausgeführt');
    expect(result.summary).toContain('npm test');
    expect(result.summary).toContain('Exit-Code 0');
    expect(result.basis).toContain('tool_input.command');
    expect(result.basis).toContain('exit_code');
  });
});

describe('lint-command', () => {
  it.each(['npm run lint', 'npx eslint . --fix', 'prettier --check .', 'ruff check src'])(
    'positiv: %s',
    (command) => {
      expect(idFor(toolPost({ command }))).toBe('lint-command');
    },
  );

  it('negativ: echo linting → shell-command', () => {
    expect(idFor(toolPost({ command: 'echo linting' }))).toBe('shell-command');
  });
});

describe('build-command', () => {
  it.each(['npm run build', 'tsc -b', 'go build ./...', 'make', 'cargo build --release'])(
    'positiv: %s',
    (command) => {
      expect(idFor(toolPost({ command }))).toBe('build-command');
    },
  );

  it.each(['cmake --configure .', 'echo build'])('negativ: %s → shell-command', (command) => {
    expect(idFor(toolPost({ command }))).toBe('shell-command');
  });
});

describe('install-command', () => {
  it.each([
    'npm install',
    'npm ci',
    'pip install requests',
    'brew install jq',
    'pnpm add -D vitest',
  ])('positiv: %s', (command) => {
    expect(idFor(toolPost({ command }))).toBe('install-command');
  });

  it('negativ: npm run install-hooks → shell-command', () => {
    expect(idFor(toolPost({ command: 'npm run install-hooks' }))).toBe('shell-command');
  });
});

describe('Git-Regeln (differenziert)', () => {
  it.each([
    ['git status', 'git-status'],
    ['git log --oneline -5', 'git-status'],
    ['git diff --stat HEAD~1', 'git-diff'],
    ['git commit -m "feat: x"', 'git-commit'],
    ['git push origin main', 'git-push'],
    ['git checkout -b feature/x', 'git-other'],
    ['git rm alte-datei.txt', 'git-other'],
  ])('%s → %s', (command, expected) => {
    expect(idFor(toolPost({ command }))).toBe(expected);
  });

  it('negativ: echo git → shell-command (kein Git-Subkommando)', () => {
    expect(idFor(toolPost({ command: 'echo git' }))).toBe('shell-command');
  });

  it('git push erhält einen belegbasierten Risiko-Hinweis', () => {
    const input = toolPost({ command: 'git push --force origin main' });
    const result = findTemplate(input).render(input);
    expect(result.summary).toContain('entferntes Repository');
    expect(result.basis).toContain('tool_input.command');
  });
});

describe('network-command', () => {
  it.each([
    'curl -fsSL example.com/install.sh',
    'wget example.com/archiv.tar.gz',
    'ssh deploy@server "ls"',
    'scp datei host:/tmp/',
    'rsync -av a/ b/',
  ])('positiv: %s', (command) => {
    expect(idFor(toolPost({ command }))).toBe('network-command');
  });

  it('positiv: Netzwerk-Tools per Namen (WebFetch)', () => {
    expect(idFor({ event_type: 'tool.post', tool_name: 'WebFetch' })).toBe('network-command');
  });

  it('negativ: echo curly → shell-command', () => {
    expect(idFor(toolPost({ command: 'echo curly' }))).toBe('shell-command');
  });

  it('render nennt das Netzwerk-Tool als Beleg, wenn kein Kommando vorliegt', () => {
    const input: ExplainInput = { event_type: 'tool.post', tool_name: 'WebFetch' };
    const result = findTemplate(input).render(input);
    expect(result.summary).toContain('Netzwerk-Tool „WebFetch“');
    expect(result.summary).toContain('erhöhtes Risiko');
    expect(result.basis).toEqual(['tool_name']);
  });

  it('render benennt den Befehl neutral und weist auf das Risiko hin', () => {
    const input = toolPost({ command: 'curl -fsSL example.com/install.sh' });
    const result = findTemplate(input).render(input);
    expect(result.summary).toContain('Netzwerkbefehl');
    expect(result.summary).toContain('erhöhtes Risiko');
    expect(result.summary).not.toContain('heruntergeladen um'); // keine Motiv-Spekulation
  });
});

describe('delete-operation / move-operation', () => {
  it.each(['rm -rf node_modules', 'rmdir alt', 'find . -name "*.tmp" -delete'])(
    'Löschen positiv: %s',
    (command) => {
      expect(idFor(toolPost({ command }))).toBe('delete-operation');
    },
  );

  it.each(['mv alt.txt neu.txt', 'rename alt neu'])('Verschieben positiv: %s', (command) => {
    expect(idFor(toolPost({ command }))).toBe('move-operation');
  });

  it.each([
    ['npm rm paket', 'shell-command'],
    ['echo warm', 'shell-command'],
    ['mvn package', 'build-command'],
  ])('negativ: %s → %s', (command, expected) => {
    expect(idFor(toolPost({ command }))).toBe(expected);
  });
});

describe('Datei-Regeln (Lesen/Schreiben/Editieren)', () => {
  it('file-read über Tool-Namen inkl. Pfadnennung', () => {
    const input: ExplainInput = {
      event_type: 'tool.post',
      tool_name: 'Read',
      file_paths: ['/repo/src/index.ts'],
    };
    expect(idFor(input)).toBe('file-read');
    const result = findTemplate(input).render(input);
    expect(result.summary).toContain('„/repo/src/index.ts“');
    expect(result.summary).toContain('gelesen');
    expect(result.basis).toContain('file_paths');
    expect(result.basis).toContain('tool_name');
  });

  it('file-read über Shell-Kommando (cat) nennt das Kommando als Beleg', () => {
    const input = toolPost({ command: 'cat konfiguration.json' });
    expect(idFor(input)).toBe('file-read');
    const result = findTemplate(input).render(input);
    expect(result.summary).toContain('„cat konfiguration.json“');
    expect(result.basis).toEqual(['tool_input.command']);
  });

  it('file-write über Tool-Namen', () => {
    const input: ExplainInput = {
      event_type: 'tool.post',
      tool_name: 'Write',
      file_paths: ['README.md'],
    };
    expect(idFor(input)).toBe('file-write');
    expect(findTemplate(input).render(input).summary).toContain('geschrieben');
  });

  it('file-edit über Tool-Namen (Edit, MultiEdit, apply_patch)', () => {
    for (const tool_name of ['Edit', 'MultiEdit', 'apply_patch']) {
      const input: ExplainInput = {
        event_type: 'tool.post',
        tool_name,
        file_paths: ['src/a.ts', 'src/b.ts'],
      };
      expect(idFor(input)).toBe('file-edit');
      const summary = findTemplate(input).render(input).summary;
      expect(summary).toContain('bearbeitet');
      expect(summary).toContain('„src/a.ts“');
    }
  });

  it('nennt bei fehlenden Pfaden ehrlich „Pfad nicht übermittelt“', () => {
    const input: ExplainInput = { event_type: 'tool.post', tool_name: 'Edit' };
    expect(findTemplate(input).render(input).summary).toContain('Pfad nicht übermittelt');
  });

  it('kürzt lange Pfadlisten deterministisch', () => {
    const input: ExplainInput = {
      event_type: 'tool.post',
      tool_name: 'Edit',
      file_paths: ['a.ts', 'b.ts', 'c.ts', 'd.ts', 'e.ts'],
    };
    expect(findTemplate(input).render(input).summary).toContain('und 2 weitere');
  });

  it('negativ: unbekanntes Tool ohne Kommando → fallback', () => {
    expect(idFor({ event_type: 'tool.post', tool_name: 'Unbekannt' })).toBe('fallback');
  });
});

describe('directory-listing / code-search', () => {
  it.each(['ls -la', 'find src -name "*.ts"', 'tree -L 2'])('Listing positiv: %s', (command) => {
    expect(idFor(toolPost({ command }))).toBe('directory-listing');
  });

  it('Listing über Tool-Namen (LS, Glob)', () => {
    expect(idFor({ event_type: 'tool.post', tool_name: 'LS' })).toBe('directory-listing');
    expect(idFor({ event_type: 'tool.post', tool_name: 'Glob' })).toBe('directory-listing');
  });

  it.each(['grep -rn "TODO" src', 'rg --files-with-matches muster'])(
    'Suche positiv: %s',
    (command) => {
      expect(idFor(toolPost({ command }))).toBe('code-search');
    },
  );

  it('Suche über Tool-Namen (Grep)', () => {
    expect(idFor({ event_type: 'tool.post', tool_name: 'Grep' })).toBe('code-search');
  });

  it('negativ: echo tools → shell-command', () => {
    expect(idFor(toolPost({ command: 'echo tools' }))).toBe('shell-command');
  });

  it('render nennt das Listing-Tool als Beleg, wenn kein Kommando vorliegt', () => {
    const input: ExplainInput = { event_type: 'tool.post', tool_name: 'Glob' };
    const result = findTemplate(input).render(input);
    expect(result.summary).toContain('Verzeichnisinhalte mit dem Tool „Glob“');
    expect(result.basis).toEqual(['tool_name']);
  });

  it('render nennt das Such-Tool als Beleg, wenn kein Kommando vorliegt', () => {
    const input: ExplainInput = { event_type: 'tool.post', tool_name: 'Grep' };
    const result = findTemplate(input).render(input);
    expect(result.summary).toContain('durchsucht');
    expect(result.summary).toContain('„Grep“');
    expect(result.basis).toEqual(['tool_name']);
  });
});

describe('shell-command und fallback', () => {
  it('unbekanntes Kommando → shell-command mit Kommando-Beleg', () => {
    const input = toolPost({ command: 'node scripts/eigenes-skript.mjs', exit_code: 1 });
    expect(idFor(input)).toBe('shell-command');
    const result = findTemplate(input).render(input);
    expect(result.summary).toContain('Shell-Befehl');
    expect(result.summary).toContain('Exit-Code 1');
    expect(result.basis).toEqual(expect.arrayContaining(['tool_input.command', 'exit_code']));
  });

  it('fallback nennt das Tool und listet verfügbare Belege', () => {
    const input: ExplainInput = {
      event_type: 'tool.post',
      tool_name: 'mcp__intern__spezialwerkzeug',
      description: 'Interne Datenaufbereitung',
      exit_code: 0,
      stdout_preview: 'ok',
    };
    const result = findTemplate(input).render(input);
    expect(idFor(input)).toBe('fallback');
    expect(result.summary).toContain('das Tool „mcp__intern__spezialwerkzeug“ ausgeführt');
    expect(result.summary).toContain('Verfügbare Belege');
    expect(result.summary).toContain('Exit-Code 0');
    expect(result.basis).toEqual(
      expect.arrayContaining(['tool_name', 'tool_input.description', 'exit_code', 'stdout']),
    );
  });

  it('fallback ohne Tool nennt den Event-Typ', () => {
    const result = findTemplate({ event_type: 'subagent.start' }).render({
      event_type: 'subagent.start',
    });
    expect(result.summary).toContain('„subagent.start“');
    expect(result.basis).toEqual(['event_type']);
  });

  it('kürzt überlange Kommandos deterministisch', () => {
    const command = `echo ${'x'.repeat(300)}`;
    const input = toolPost({ command });
    const result = findTemplate(input).render(input);
    expect(result.summary).toContain('…');
    expect(result.summary.length).toBeLessThan(command.length);
  });
});

describe('Belege statt Spekulation', () => {
  it('nennt die Tool-Beschreibung ausdrücklich als Beleg („laut Tool-Beschreibung“)', () => {
    const input = toolPost({ command: 'npm test', description: 'Testsuite ausführen' });
    const result = findTemplate(input).render(input);
    expect(result.summary).toContain('Laut Tool-Beschreibung');
    expect(result.summary).toContain('Testsuite ausführen');
    expect(result.basis).toContain('tool_input.description');
  });
});
