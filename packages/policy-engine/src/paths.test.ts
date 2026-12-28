import { mkdtempSync, mkdirSync, symlinkSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { expandHome, resolveInsideWorkspace } from './paths.js';

const WS = '/home/user/projekt';
const HOME = '/home/user';

describe('expandHome', () => {
  it('expandiert ~, ~/…, $HOME, ${HOME}', () => {
    expect(expandHome('~', HOME)).toBe(HOME);
    expect(expandHome('~/x', HOME)).toBe(path.join(HOME, 'x'));
    expect(expandHome('$HOME', HOME)).toBe(HOME);
    expect(expandHome('${HOME}/x', HOME)).toBe(path.join(HOME, 'x'));
  });

  it('lässt gewöhnliche Pfade unverändert', () => {
    expect(expandHome('src/index.ts', HOME)).toBe('src/index.ts');
    expect(expandHome('/etc/passwd', HOME)).toBe('/etc/passwd');
  });
});

describe('resolveInsideWorkspace', () => {
  it('erkennt Pfade innerhalb des Workspace', () => {
    const r = resolveInsideWorkspace('src/index.ts', WS, WS, { homedir: HOME });
    expect(r.inside).toBe(true);
    expect(r.grund).toBe('ok');
    expect(r.resolved).toBe(path.join(WS, 'src/index.ts'));
  });

  it('erkennt den Workspace-Root selbst als innen', () => {
    expect(resolveInsideWorkspace('.', WS, WS, { homedir: HOME }).inside).toBe(true);
  });

  it('erkennt ../-Traversal als außerhalb', () => {
    const r = resolveInsideWorkspace('../../etc/passwd', WS, WS, { homedir: HOME });
    expect(r.inside).toBe(false);
    expect(r.grund).toBe('traversal');
  });

  it('erkennt absolute Ausbrüche als außerhalb', () => {
    const r = resolveInsideWorkspace('/etc/passwd', WS, WS, { homedir: HOME });
    expect(r.inside).toBe(false);
    expect(r.grund).toBe('absolut-ausserhalb');
  });

  it('erkennt ~-Expansion außerhalb des Workspace', () => {
    const r = resolveInsideWorkspace('~/.ssh/id_rsa', WS, WS, { homedir: HOME });
    expect(r.inside).toBe(false);
    expect(r.grund).toBe('home-ausserhalb');
  });

  it('lässt ~ zu, wenn der Workspace im Home liegt', () => {
    const r = resolveInsideWorkspace('~/projekt/src', WS, WS, { homedir: HOME });
    expect(r.inside).toBe(true);
  });

  it('behandelt leere Pfade als außerhalb (grund=leer)', () => {
    const r = resolveInsideWorkspace('   ', WS, WS, { homedir: HOME });
    expect(r.inside).toBe(false);
    expect(r.grund).toBe('leer');
  });

  it('prüft standardmäßig NICHT auf Symlinks (dokumentierte Grenze)', () => {
    const r = resolveInsideWorkspace('src', WS, WS, { homedir: HOME });
    expect(r.symlinkGeprueft).toBe(false);
    expect(r.symlinkAusbruch).toBe(false);
  });
});

describe('resolveInsideWorkspace: optionaler Symlink-Check', () => {
  let tmp: string | null = null;

  afterEach(() => {
    if (tmp !== null) {
      rmSync(tmp, { recursive: true, force: true });
      tmp = null;
    }
  });

  it('erkennt einen Symlink-Ausbruch aus dem Workspace bei pruefeSymlinks', () => {
    tmp = mkdtempSync(path.join(os.tmpdir(), 'pe-paths-'));
    const ws = path.join(tmp, 'ws');
    const aussen = path.join(tmp, 'aussen');
    mkdirSync(ws);
    mkdirSync(aussen);
    // ws/link -> ../aussen (zeigt lexikalisch innen, real nach außen)
    symlinkSync(aussen, path.join(ws, 'link'));

    const lexikalisch = resolveInsideWorkspace('link', ws, ws);
    expect(lexikalisch.inside).toBe(true); // lexikalisch innen …

    const mitCheck = resolveInsideWorkspace('link', ws, ws, { pruefeSymlinks: true });
    expect(mitCheck.symlinkGeprueft).toBe(true);
    expect(mitCheck.symlinkAusbruch).toBe(true); // … real außerhalb.
  });
});
