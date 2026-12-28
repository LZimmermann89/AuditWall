import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { commandNotOnPath, missingHookFiles } from './hook-files.js';

let ordner: string;
let node: string;
let skript: string;

beforeEach(() => {
  ordner = mkdtempSync(path.join(os.tmpdir(), 'auditwall mit leerzeichen-'));
  node = path.join(ordner, 'node');
  skript = path.join(ordner, 'auditwall-hook.mjs');
  writeFileSync(node, '');
  writeFileSync(skript, '');
});

afterEach(() => {
  rmSync(ordner, { recursive: true, force: true });
});

describe('missingHookFiles', () => {
  it('meldet nichts, solange Programm und Skript da sind', () => {
    expect(missingHookFiles(`"${node}" "${skript}" --codex`)).toEqual([]);
  });

  it('nennt das fehlende Programm und das fehlende Skript', () => {
    rmSync(node);
    expect(missingHookFiles(`"${node}" "${skript}"`)).toEqual([node]);
    rmSync(skript);
    expect(missingHookFiles(`"${node}" "${skript}"`)).toEqual([node, skript]);
    expect(missingHookFiles(`'${node}' '${skript}'`)).toEqual([node, skript]);
  });

  it('erkennt AuditWall auch hinter einem anderen Programm und ohne Anführungszeichen', () => {
    expect(missingHookFiles('node /gibt/es/nicht/auditwall-hook.mjs')).toEqual([
      '/gibt/es/nicht/auditwall-hook.mjs',
    ]);
    expect(missingHookFiles('/gibt/es/nicht/auditwall hook')).toEqual(['/gibt/es/nicht/auditwall']);
  });

  it('nimmt ein Kommando aus einzelnen Teilen, auch mit Leerzeichen im Pfad', () => {
    expect(missingHookFiles([node, skript])).toEqual([]);
    rmSync(skript);
    expect(missingHookFiles([node, skript])).toEqual([skript]);
  });

  it.each([
    ['Aufruf über den Suchpfad', 'auditwall hook'],
    ['Variable', '"$HOME/bin/auditwall" hook'],
    ['Variable mitten im Pfad', '"/opt/$USER/auditwall" hook'],
    ['zusammengesetzte Anführungszeichen', '"$HOME"/bin/auditwall hook'],
    ['Home-Kürzel', '~/bin/auditwall hook'],
    ['maskiertes Leerzeichen', '/gibt/es\\ nicht/auditwall hook'],
    ['Ausgabe eines anderen Kommandos', '$(which node) hook'],
    ['anderer Pfad als Argument', 'auditwall hook --root /gibt/es/nicht/akten'],
    ['leeres Kommando', ''],
  ])('behauptet nichts, was es nicht nachschlagen kann: %s', (_name, kommando) => {
    expect(missingHookFiles(kommando)).toEqual([]);
  });
});

describe('commandNotOnPath', () => {
  const endung = process.platform === 'win32' ? '.CMD' : '';
  const mitPfad = (...ordnerliste: string[]): NodeJS.ProcessEnv => ({
    PATH: ordnerliste.join(path.delimiter),
  });

  it('nennt AuditWall oder Node, wenn sie in keinem Ordner des Suchpfads liegen', () => {
    const env = mitPfad('/gibt/es/nicht', ordner);
    rmSync(node);
    expect(commandNotOnPath('auditwall hook --codex', env)).toBe('auditwall');
    expect(commandNotOnPath('"auditwall" hook', env)).toBe('auditwall');
    expect(commandNotOnPath('node /opt/auditwall-hook.mjs', env)).toBe('node');
  });

  it('ist zufrieden, sobald das Programm in einem der Ordner startbar ist', () => {
    const programm = path.join(ordner, `auditwall${endung}`);
    writeFileSync(programm, '');
    chmodSync(programm, 0o755);
    expect(commandNotOnPath('auditwall hook', mitPfad('/gibt/es/nicht', ordner))).toBeNull();
  });

  it.skipIf(process.platform === 'win32')('zählt weder Ordner noch Dateien ohne Startrecht', () => {
    mkdirSync(path.join(ordner, 'auditwall'));
    expect(commandNotOnPath('auditwall hook', mitPfad(ordner))).toBe('auditwall');
    chmodSync(node, 0o644);
    expect(commandNotOnPath('node auditwall-hook.mjs', mitPfad(ordner))).toBe('node');
  });

  it.each(['npx auditwall hook', '/opt/auditwall hook', '$NODE auditwall-hook.mjs', ''])(
    'sagt nichts über %j',
    (command) => {
      expect(commandNotOnPath(command, mitPfad('/gibt/es/nicht'))).toBeNull();
    },
  );

  it('sagt ohne Suchpfad nichts', () => {
    expect(commandNotOnPath('auditwall hook', {})).toBeNull();
  });
});
