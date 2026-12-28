/**
 * Suche nach dem Node für den Hook, ohne Electron-Fenster. Die App selbst darf nie
 * als Interpreter herauskommen: Der Hook startete dann die Oberfläche und hinge.
 */

import path from 'node:path';
import { describe, expect, it } from 'vitest';

import { findeNode, NODE_MINDESTFASSUNG, type NodeSuche } from './node-interpreter.js';

const APP = '/Applications/AuditWall.app/Contents/MacOS/AuditWall';
/** Suchpfad einer App, die aus dem Finder gestartet wurde. */
const FINDER_PFAD = '/usr/bin:/bin:/usr/sbin:/sbin';

/** Rechner, auf dem genau diese Node-Programme liegen (Pfad → Hauptversion). */
function rechner(programme: Record<string, number | null>, mehr: Partial<NodeSuche> = {}) {
  const pfade = Object.keys(programme);
  return findeNode({
    execPath: APP,
    istElectron: true,
    pathVar: FINDER_PFAD,
    home: '/Users/x',
    platform: 'darwin',
    existiert: (pfad) => pfade.includes(pfad),
    inhalt: (ordner) =>
      pfade
        .filter((pfad) => pfad.startsWith(`${ordner}/`))
        .map((pfad) => pfad.slice(ordner.length + 1).split('/')[0] as string),
    hauptversion: (pfad) => programme[pfad] ?? null,
    ...mehr,
  });
}

describe('findeNode', () => {
  it('nimmt unter Node das laufende Programm selbst', () => {
    expect(rechner({}, { istElectron: false, execPath: '/usr/bin/node' })).toEqual({
      nodePath: '/usr/bin/node',
      nodeZuAlt: null,
    });
  });

  it('sucht unter Electron im Suchpfad, der erste Treffer gilt', () => {
    const fund = rechner(
      { '/a/bin/node': 24, '/b/bin/node': 26, '/opt/homebrew/bin/node': 26 },
      { pathVar: '/leer:/a/bin:/b/bin' },
    );
    expect(fund).toEqual({ nodePath: '/a/bin/node', nodeZuAlt: null });
  });

  it.each([
    ['Homebrew', '/opt/homebrew/bin/node'],
    ['Installationspaket oder Homebrew auf Intel', '/usr/local/bin/node'],
    ['MacPorts', '/opt/local/bin/node'],
    ['Homebrew mit fester Fassung', '/opt/homebrew/opt/node@24/bin/node'],
    ['Volta', '/Users/x/.volta/bin/node'],
    ['nvm', '/Users/x/.nvm/versions/node/v24.3.0/bin/node'],
    ['fnm', '/Users/x/.local/share/fnm/aliases/default/bin/node'],
    ['fnm, älterer Ordner', '/Users/x/Library/Application Support/fnm/aliases/default/bin/node'],
  ])('findet Node trotz kurzem Suchpfad: %s', (_name, pfad) => {
    expect(rechner({ [pfad]: NODE_MINDESTFASSUNG })).toEqual({ nodePath: pfad, nodeZuAlt: null });
  });

  it('nimmt bei mehreren Fassungen eines Verwalters die neueste', () => {
    const nvm = (v: string): string => `/Users/x/.nvm/versions/node/${v}/bin/node`;
    const fund = rechner({ [nvm('v24.9.1')]: 24, [nvm('v24.10.0')]: 24, [nvm('v9.11.2')]: 9 });
    expect(fund.nodePath).toBe(nvm('v24.10.0'));
  });

  it('übergeht ein zu altes Node, wenn es ein passendes gibt', () => {
    const fund = rechner({ '/usr/bin/node': 18, '/opt/homebrew/bin/node': 26 });
    expect(fund).toEqual({ nodePath: '/opt/homebrew/bin/node', nodeZuAlt: null });
  });

  it('nennt die neueste zu alte Fassung, wenn es keine passende gibt', () => {
    const fund = rechner({ '/usr/bin/node': 22, '/opt/homebrew/bin/node': 18 });
    expect(fund).toEqual({ nodePath: null, nodeZuAlt: 22 });
  });

  it('übergeht ein Node, das nicht startet', () => {
    expect(rechner({ '/usr/bin/node': null })).toEqual({ nodePath: null, nodeZuAlt: null });
  });

  it('nimmt keinen Ordner, der nur für ein Terminal gilt', () => {
    const fluechtig = '/Users/x/.local/state/fnm_multishells/123_456/bin';
    const fund = rechner({ [`${fluechtig}/node`]: 26 }, { pathVar: fluechtig });
    expect(fund.nodePath).toBeNull();
  });

  it('findet nichts, wenn es nichts gibt', () => {
    expect(rechner({}, { pathVar: undefined })).toEqual({ nodePath: null, nodeZuAlt: null });
  });

  it('sucht unter Windows nach node.exe, auch am üblichen Ort', () => {
    const ziel = 'C:\\Program Files\\nodejs\\node.exe';
    const windows = { platform: 'win32', home: 'C:\\Users\\x' } as const;
    expect(
      rechner({ 'D:\\node\\node.exe': 24 }, { ...windows, pathVar: 'C:\\Windows;D:\\node' }),
    ).toEqual({ nodePath: 'D:\\node\\node.exe', nodeZuAlt: null });
    expect(rechner({ [ziel]: 24 }, { ...windows, pathVar: 'C:\\Windows' }).nodePath).toBe(ziel);
  });

  it('sucht unter Linux nicht in den Ordnern von macOS', () => {
    const nurMac = { '/opt/homebrew/bin/node': 26, '/opt/local/bin/node': 26 };
    expect(rechner(nurMac, { platform: 'linux' }).nodePath).toBeNull();
    expect(rechner({ '/usr/bin/node': 24 }, { platform: 'linux', pathVar: '' }).nodePath).toBe(
      '/usr/bin/node',
    );
  });

  it('fragt ein echtes Programm nach seiner Version', () => {
    const fund = findeNode({
      execPath: APP,
      istElectron: true,
      pathVar: path.dirname(process.execPath),
      home: '/gibt/es/nicht',
      platform: process.platform,
    });
    expect(fund.nodePath).toBe(process.execPath);
  });
});
