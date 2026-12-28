/**
 * Sucht das Node, mit dem der Aufzeichnungs-Hook läuft. Ohne Electron-Import,
 * damit die Entscheidung ohne Fenster testbar bleibt.
 *
 * Im Electron-Main-Prozess ist `process.execPath` die App selbst. Stünde sie als
 * Interpreter in `~/.claude/settings.json`, startete jedes Hook-Ereignis die
 * Oberfläche, und der Agent hinge bis zur Zeitgrenze. `ELECTRON_RUN_AS_NODE=1` im
 * Kommando hängt von der Shell ab, Codex führt Kommandos teils ohne Shell aus.
 * Deshalb braucht es ein echtes Node. Findet sich keines, trägt die App keinen
 * Hook ein und sagt, was fehlt ({@link ./hook-command.hookHindernis}).
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import path from 'node:path';

/** Älteste Hauptversion von Node, mit der der Hook läuft (`engines` in package.json). */
export const NODE_MINDESTFASSUNG = 24;

/** Umgebung der Suche; die Zugriffe auf das System sind für Tests austauschbar. */
export interface NodeSuche {
  /** `process.execPath` des laufenden Prozesses. */
  execPath: string;
  /** true, wenn der Prozess unter Electron läuft (`process.versions.electron` gesetzt). */
  istElectron: boolean;
  /** Umgebungsvariable `PATH` oder `Path`. */
  pathVar: string | undefined;
  /** Home-Verzeichnis, in dem Versionsverwalter ihre Installationen ablegen. */
  home: string;
  /** `process.platform`. */
  platform: NodeJS.Platform;
  existiert?: (pfad: string) => boolean;
  /** Namen in einem Ordner; leer, wenn es ihn nicht gibt. */
  inhalt?: (ordner: string) => string[];
  /** Hauptversion eines Node-Programms; `null`, wenn es nicht startet. */
  hauptversion?: (pfad: string) => number | null;
}

export interface NodeFund {
  /** Absoluter Pfad eines geeigneten Node, sonst `null`. */
  nodePath: string | null;
  /** Hauptversion eines gefundenen, aber zu alten Node. */
  nodeZuAlt: number | null;
}

function ordnerInhalt(ordner: string): string[] {
  try {
    return readdirSync(ordner);
  } catch {
    return [];
  }
}

/** Fragt ein Programm mit `--version` nach seiner Hauptversion. */
function frageHauptversion(pfad: string): number | null {
  const lauf = spawnSync(pfad, ['--version'], { encoding: 'utf8', timeout: 3000 });
  const treffer = /^v(\d+)\./.exec(lauf.stdout ?? '');
  return treffer?.[1] !== undefined ? Number(treffer[1]) : null;
}

/** Unterordner je Version, die neueste zuerst. */
function versionen(suche: NodeSuche, ordner: string, anfang: string): string[] {
  return (suche.inhalt ?? ordnerInhalt)(ordner)
    .filter((name) => name.startsWith(anfang))
    .sort((a, b) => b.localeCompare(a, 'en', { numeric: true }))
    .map((name) => path.posix.join(ordner, name, 'bin'));
}

/**
 * Ordner, in denen Node üblicherweise liegt. Eine aus dem Finder gestartete App
 * bekommt nur einen kurzen Suchpfad, in dem Homebrew und Versionsverwalter fehlen.
 */
function ueblicheOrdner(suche: NodeSuche): string[] {
  if (suche.platform === 'win32') return ['C:\\Program Files\\nodejs'];
  const imHome = (...teile: string[]): string => path.posix.join(suche.home, ...teile);
  const mac = suche.platform === 'darwin';
  return [
    ...(mac ? ['/opt/homebrew/bin'] : []),
    '/usr/local/bin',
    ...(mac
      ? [
          '/opt/local/bin',
          // Homebrew verlinkt ältere Fassungen wie `node@24` nicht in seinen bin-Ordner.
          ...versionen(suche, '/opt/homebrew/opt', 'node@'),
          ...versionen(suche, '/usr/local/opt', 'node@'),
        ]
      : ['/usr/bin']),
    imHome('.volta', 'bin'),
    ...versionen(suche, imHome('.nvm', 'versions', 'node'), 'v'),
    imHome('.local', 'share', 'fnm', 'aliases', 'default', 'bin'),
    imHome('.fnm', 'aliases', 'default', 'bin'),
    ...(mac ? [imHome('Library', 'Application Support', 'fnm', 'aliases', 'default', 'bin')] : []),
  ];
}

/**
 * Findet ein Node ab {@link NODE_MINDESTFASSUNG}: erst im Suchpfad, dann an den
 * üblichen Orten. Läuft der Prozess selbst unter Node (Tests, CLI), ist er es schon.
 */
export function findeNode(suche: NodeSuche): NodeFund {
  if (!suche.istElectron) return { nodePath: suche.execPath, nodeZuAlt: null };

  const existiert = suche.existiert ?? existsSync;
  const hauptversion = suche.hauptversion ?? frageHauptversion;
  const windows = suche.platform === 'win32';
  const { join, delimiter } = windows ? path.win32 : path.posix;
  const suchpfad = (suche.pathVar ?? '')
    .split(delimiter)
    // fnm legt je Terminal einen Ordner an, der mit dem Terminal verschwindet.
    .filter((ordner) => ordner !== '' && !ordner.includes('fnm_multishells'));

  let nodeZuAlt: number | null = null;
  for (const ordner of new Set([...suchpfad, ...ueblicheOrdner(suche)])) {
    const kandidat = join(ordner, windows ? 'node.exe' : 'node');
    if (!existiert(kandidat)) continue;
    const version = hauptversion(kandidat);
    if (version === null) continue;
    if (version >= NODE_MINDESTFASSUNG) return { nodePath: kandidat, nodeZuAlt: null };
    nodeZuAlt = Math.max(nodeZuAlt ?? 0, version);
  }
  return { nodePath: null, nodeZuAlt };
}
