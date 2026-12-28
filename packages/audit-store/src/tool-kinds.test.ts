import { describe, expect, it } from 'vitest';

import {
  changesFiles,
  parseMcpToolName,
  patchedFiles,
  runsCommands,
  toolCommand,
  toolFilePaths,
  toolKind,
  toolSearchPatterns,
  toolWorkingDir,
} from './tool-kinds.js';

const PATCH = [
  '*** Begin Patch',
  '*** Add File: neu/a.txt',
  '+*** Delete File: nur-Inhalt.txt',
  '*** Update File: b.txt  ',
  '*** Move to: c.txt',
  '@@',
  '-alt',
  '+neu',
  '*** Delete File: d.txt\r',
  '*** End Patch',
].join('\n');

describe('toolKind: gleiche Bedeutung, andere Namen', () => {
  it.each([
    ['shell', ['Bash', 'shell', 'exec_command', 'run_shell_command']],
    ['write', ['Write', 'write_file']],
    ['edit', ['Edit', 'MultiEdit', 'NotebookEdit', 'apply_patch', 'replace']],
    ['read', ['Read', 'read_file', 'read_many_files']],
    ['list', ['Glob', 'LS', 'glob', 'list_directory']],
    ['search', ['Grep', 'grep_search', 'search_file_content']],
    ['network', ['WebFetch', 'web_fetch', 'WebSearch', 'google_web_search']],
    ['other', ['Task', 'mcp__dateien__write_file', 'mcp_dateien_write_file', '', 'constructor']],
  ])('%s: %j', (art, namen) => {
    for (const name of namen) expect(toolKind(name)).toBe(art);
  });

  it('Dateien ändern und Kommandos ausführen schließen sich aus', () => {
    expect(['Write', 'replace', 'apply_patch'].every(changesFiles)).toBe(true);
    expect(['Bash', 'Read', 'Task'].some(changesFiles)).toBe(false);
    expect(runsCommands('run_shell_command')).toBe(true);
    expect(runsCommands('apply_patch')).toBe(false);
  });
});

describe('parseMcpToolName', () => {
  it.each([
    ['mcp__db__query', { server: 'db', tool: 'query' }],
    ['mcp__mein_server__lies__alles', { server: 'mein_server', tool: 'lies__alles' }],
    ['mcp_db_query', { server: 'db', tool: 'query' }],
    ['mcp_mein_server_query', { server: 'mein', tool: 'server_query' }],
    ['mcp__db', null],
    ['mcp____x', null],
    ['Bash', null],
  ])('%s', (name, erwartet) => {
    expect(parseMcpToolName(name)).toEqual(erwartet);
  });
});

describe('Patches', () => {
  it('nennt jede Datei aus den Kopfzeilen, nicht aus dem Inhalt', () => {
    expect(patchedFiles(PATCH)).toEqual(['neu/a.txt', 'b.txt', 'c.txt', 'd.txt']);
    expect(patchedFiles('*** Add File: a\n*** Add File: a\n*** Add File:  ')).toEqual(['a']);
  });

  it('ein Patch ist kein Kommando, seine Dateien sind Ziele', () => {
    expect(toolCommand('apply_patch', { command: PATCH })).toBeUndefined();
    expect(toolFilePaths('apply_patch', { command: PATCH })).toEqual(patchedFiles(PATCH));
    expect(toolFilePaths('Bash', { command: PATCH })).toEqual([]);
    expect(toolCommand('Bash', { command: 'ls' })).toBe('ls');
    expect(toolCommand('mcp__sh__run', { command: 'ls' })).toBe('ls');
    expect(toolCommand('Bash', { command: ['ls'] })).toBeUndefined();
  });
});

describe('Orte in der Eingabe', () => {
  it('liest die Felder aller Agenten und nennt jeden Pfad einmal', () => {
    const eingabe = { file_path: 'a', path: 'b', notebook_path: 'c', dir_path: 'd' };
    expect(toolFilePaths('Read', { ...eingabe, file_paths: ['a', 'e', 5, ' '] })).toEqual([
      'a',
      'b',
      'c',
      'd',
      'e',
    ]);
    for (const leer of [null, undefined, 'x', ['a'], { file_path: 5 }]) {
      expect(toolFilePaths('Read', leer)).toEqual([]);
    }
  });

  it('dir_path ist bei der Shell der Arbeitsordner und kein Ziel', () => {
    const eingabe = { command: 'ls', dir_path: 'unter' };
    expect(toolFilePaths('run_shell_command', eingabe)).toEqual([]);
    expect(toolWorkingDir('run_shell_command', eingabe)).toBe('unter');
    expect(toolWorkingDir('list_directory', eingabe)).toBeUndefined();
  });

  it.each([
    [
      { path: 'src', glob: '*.pem !*.test.pem' },
      { ordner: 'src', muster: ['*.pem'] },
    ],
    [
      { dir_path: 'src', include_pattern: '*.ts' },
      { ordner: 'src', muster: ['*.ts'] },
    ],
    [{ include: ['a/**', 'b.txt', '!c'] }, { ordner: '', muster: ['a/**', 'b.txt'] }],
    [{ pattern: 'suchtext' }, { ordner: '', muster: [] }],
    ['kein Objekt', { ordner: '', muster: [] }],
  ])('Suchmuster %j', (eingabe, erwartet) => {
    expect(toolSearchPatterns(eingabe)).toEqual(erwartet);
  });
});
