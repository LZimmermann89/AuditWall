/**
 * Gibt es noch, was ein eingetragener Hook startet? Wird die App oder Node
 * verschoben oder gelöscht, zeigt der Eintrag ins Leere, und der Agent arbeitet
 * ohne Aufzeichnung weiter.
 */

import { accessSync, constants, existsSync, statSync } from 'node:fs';
import path from 'node:path';

/** Name, unter AuditWall als Programm oder Hook-Skript aufgerufen wird. */
const EIGENER_NAME = /(?:^|[\\/])auditwall(?:-hook)?(?:\.[A-Za-z0-9]+)?$/;

/**
 * Text eines Wortes, wie ihn die Shell weitergibt. Leer, wenn sie ihn erst
 * auflöst (Variablen, Escapes, zusammengesetzte Anführungszeichen): Dann lässt
 * sich der Pfad nicht nachschlagen.
 */
function klartext(wort: string): string {
  if (path.sep === '/' && wort.includes('\\')) return '';
  const treffer = /^(?:"([^"$`]*)"|'([^']*)'|([^"'$`;&|<>()]+))$/.exec(wort);
  return treffer?.[1] ?? treffer?.[2] ?? treffer?.[3] ?? '';
}

/** Wörter eines Kommandos, wie die Shell sie weitergibt. */
function kommandoworte(command: string): string[] {
  return (command.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) ?? []).map(klartext);
}

/**
 * Dateien, die ein Hook-Kommando mit festem Pfad startet und die es nicht gibt:
 * das Programm am Anfang und AuditWall selbst. Ein Aufruf über den Suchpfad
 * (`auditwall hook`) nennt keinen Pfad und ergibt eine leere Liste.
 */
export function missingHookFiles(command: string | readonly string[]): string[] {
  const worte = typeof command === 'string' ? kommandoworte(command) : command;
  return worte.filter(
    (wort, i) => path.isAbsolute(wort) && (i === 0 || EIGENER_NAME.test(wort)) && !existsSync(wort),
  );
}

/** Lässt sich die Datei starten? */
function startbar(datei: string): boolean {
  try {
    accessSync(datei, constants.X_OK);
    return statSync(datei).isFile();
  } catch {
    return false;
  }
}

/**
 * Name des Programms, das ein Kommando über den Suchpfad startet (`auditwall hook`)
 * und das dort nicht liegt, sonst `null`. Ohne Suchpfad in `env` und bei anderen
 * Programmen als AuditWall und Node gibt es keine Aussage: Es könnte ein Befehl sein,
 * den die Shell selbst kennt.
 */
export function commandNotOnPath(command: string, env: NodeJS.ProcessEnv): string | null {
  const [programm = ''] = kommandoworte(command);
  const suchpfad = env['PATH'];
  if (suchpfad === undefined || !/^(?:auditwall|node)$/.test(programm)) return null;
  const endungen =
    process.platform === 'win32' ? (env['PATHEXT'] ?? '.COM;.EXE;.BAT;.CMD').split(';') : [''];
  const gefunden = suchpfad
    .split(path.delimiter)
    .some((ordner) => endungen.some((endung) => startbar(path.resolve(ordner, programm + endung))));
  return gefunden ? null : programm;
}
