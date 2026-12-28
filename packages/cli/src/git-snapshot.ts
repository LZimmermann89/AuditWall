/**
 * git-snapshot.ts: der Stand eines Git-Projekts zu einem Zeitpunkt.
 *
 * Direkt vor einer Aktion hält der Hook fest, welche Dateien schon geändert und noch
 * nicht eingecheckt sind. Nach der Aktion zeigt der Vergleich, was in dieser Zeit
 * dazugekommen ist. Gemerkt werden Pfade, Größen, Zeiten und Prüfsummen, keine Inhalte.
 *
 * Alle Git-Aufrufe lesen nur, laufen ohne Shell und lassen den Index in Ruhe
 * (`--no-optional-locks`), damit sie dem Agenten nicht in die Quere kommen.
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  type BigIntStats,
} from 'node:fs';
import path from 'node:path';

import { configDir, ordnerAnlegen, writeDateiSicher } from '@auditwall/audit-store';

/** Mehr schon geänderte Dateien vergleicht der Hook nicht, das dauerte zu lange. */
export const MAX_GEAENDERTE_DATEIEN = 5_000;
/** Größere Dateien vergleicht der Hook über Größe und Zeiten statt über den Inhalt. */
const MAX_PRUEFSUMME_BYTES = 1024 * 1024;
const MAX_PRUEFSUMMEN_GESAMT = 32 * 1024 * 1024;
/** Kommt zu einer Aktion kein Ende (abgelehnt, abgebrochen), verfällt ihr Vorstand. */
const VERFALL_MS = 24 * 60 * 60 * 1000;

const GIT_VORGABEN = ['--no-optional-locks', '-c', 'core.fsmonitor=false'];
/**
 * Pfade gelten wörtlich, und es zählt der Ordner der Aktion. Startet der Agent selbst aus
 * einem Git-Hook, zeigen die Variablen von dort sonst auf ein anderes Projekt.
 */
const GIT_UMGEBUNG = {
  GIT_LITERAL_PATHSPECS: '1',
  GIT_DIR: undefined,
  GIT_WORK_TREE: undefined,
  GIT_INDEX_FILE: undefined,
};

/**
 * Führt ein lesendes Git-Kommando aus. Liefert die Ausgabe ohne letzten Zeilenumbruch
 * oder `null`, wenn Git fehlt oder scheitert. Wirft nie.
 */
export function git(cwd: string, args: readonly string[]): string | null {
  try {
    const out = execFileSync('git', [...GIT_VORGABEN, ...args], {
      cwd,
      encoding: 'utf8',
      env: { ...process.env, ...GIT_UMGEBUNG },
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 64 * 1024 * 1024,
      timeout: 5000,
    });
    return out.replace(/\n$/, '');
  } catch {
    return null;
  }
}

/** Der nächste Ordner ab `ordner` aufwärts, in dem ein Git-Projekt beginnt, oder `null`. */
export function ordnerMitGit(ordner: string): string | null {
  for (let hier = path.resolve(ordner); ; hier = path.dirname(hier)) {
    const s = lstat(path.join(hier, '.git'));
    // In weiteren Arbeitsbäumen und Untermodulen ist `.git` eine Datei.
    if (s?.isFile() === true || existsSync(path.join(hier, '.git', 'HEAD'))) return hier;
    if (path.dirname(hier) === hier) return null;
  }
}

/** Oberster Ordner des Git-Projekts oder `null`, wenn `cwd` in keinem liegt. */
export function repoRoot(cwd: string): string | null {
  let ordner: string;
  try {
    ordner = realpathSync(cwd);
  } catch {
    return null; // Den Ordner gibt es nicht (mehr).
  }
  return ordnerMitGit(ordner);
}

/** Commit, Zweig und alle nicht eingecheckten Dateien (Pfade ab dem obersten Ordner). */
export interface GitStatus {
  head: string;
  branch: string;
  /** Pfad zu `true`, wenn Git die Datei noch nicht kennt. */
  dateien: Map<string, boolean>;
}

/** Liest `git status --porcelain=v2 --branch -z`. */
export function parseStatus(ausgabe: string): GitStatus {
  const status: GitStatus = { head: '', branch: '', dateien: new Map() };
  for (const eintrag of ausgabe.split('\0')) {
    if (eintrag.startsWith('# branch.oid ')) {
      const oid = eintrag.slice('# branch.oid '.length);
      if (oid !== '(initial)') status.head = oid;
    } else if (eintrag.startsWith('# branch.head ')) {
      const name = eintrag.slice('# branch.head '.length);
      status.branch = name === '(detached)' ? 'HEAD' : name;
    } else if (eintrag.startsWith('? ')) {
      status.dateien.set(eintrag.slice(2), true);
    } else {
      // Bekannte Dateien tragen vor dem Pfad 8 Felder, ungelöste Konflikte 10.
      const felder = eintrag.startsWith('1 ') ? 8 : eintrag.startsWith('u ') ? 10 : 0;
      const pfad = eintrag.split(' ').slice(felder).join(' ');
      if (felder > 0 && pfad !== '') status.dateien.set(pfad, false);
    }
  }
  return status;
}

/** Aktueller Status ohne die Dateien unter `ausgenommen` (die eigene Ablage). */
export function readStatus(repo: string, ausgenommen: string): GitStatus | null {
  const ausgabe = git(repo, [
    'status',
    '--porcelain=v2',
    '--branch',
    '-z',
    '--untracked-files=all',
    '--no-renames',
  ]);
  if (ausgabe === null) return null;
  const status = parseStatus(ausgabe);
  const ablage = path.relative(echterPfad(repo), echterPfad(ausgenommen));
  if (ablage !== '' && !ablage.startsWith('..') && !path.isAbsolute(ablage)) {
    const vorsatz = `${ablage.split(path.sep).join('/')}/`;
    for (const pfad of status.dateien.keys()) {
      if (pfad.startsWith(vorsatz)) status.dateien.delete(pfad);
    }
  }
  return status;
}

function echterPfad(pfad: string): string {
  try {
    return realpathSync(pfad);
  } catch {
    return path.resolve(pfad);
  }
}

/** Woran sich erkennen lässt, ob eine Datei angefasst und ob ihr Inhalt anders ist. */
export interface DateiStand {
  /** Art, Größe und Zeiten; leer, wenn es die Datei nicht gibt. */
  merkmale: string;
  /** Prüfsumme über Inhalt und Ausführungsrecht; fehlt bei großen Dateien. */
  inhalt?: string;
}

function lstat(pfad: string): BigIntStats | null {
  try {
    return lstatSync(pfad, { bigint: true });
  } catch {
    return null;
  }
}

/** Liest den Stand einer Datei; `budget` begrenzt, wie viel dafür gelesen wird. */
export function dateiStand(pfad: string, budget: { bytes: number }): DateiStand {
  const s = lstat(pfad);
  if (s === null) return { merkmale: '' };
  const stand: DateiStand = {
    merkmale: [s.mode, s.ino, s.size, s.mtimeNs, s.ctimeNs].join(':'),
  };
  const groesse = Number(s.size);
  try {
    if (s.isSymbolicLink()) {
      stand.inhalt = `link:${readlinkSync(pfad)}`;
    } else if (s.isFile() && groesse <= Math.min(MAX_PRUEFSUMME_BYTES, budget.bytes)) {
      budget.bytes -= groesse;
      const pruefsumme = createHash('sha256').update(readFileSync(pfad)).digest('hex');
      stand.inhalt = `${(s.mode & 0o111n) === 0n ? 'datei' : 'programm'}:${pruefsumme}`;
    }
  } catch {
    // Nicht lesbar: Es bleiben Größe und Zeiten.
  }
  return stand;
}

/** Hat sich der Inhalt seit dem früheren Stand geändert? Liest nur angefasste Dateien. */
export function istAnders(vorher: DateiStand, pfad: string): boolean {
  if (dateiStand(pfad, { bytes: 0 }).merkmale === vorher.merkmale) return false;
  const nachher = dateiStand(pfad, { bytes: MAX_PRUEFSUMME_BYTES });
  return vorher.inhalt === undefined || vorher.inhalt !== nachher.inhalt;
}

/** Gibt es dort eine Datei, einen Ordner oder einen Verweis? */
export function vorhanden(pfad: string): boolean {
  return lstat(pfad) !== null;
}

/** Wurde die Datei seit `zeitpunkt` angelegt oder angefasst? */
export function seitdemBeruehrt(pfad: string, zeitpunkt: number): boolean {
  const s = lstat(pfad);
  if (s === null) return true;
  // Manche Dateisysteme führen nur ganze Sekunden.
  const spielraum = s.ctimeNs % 1_000_000_000n === 0n ? 2000 : 0;
  return Number(s.ctimeNs / 1_000_000n) + spielraum >= zeitpunkt;
}

/** Stand eines Projekts direkt vor einer Aktion. */
export interface GitVorstand {
  zeitpunkt: number;
  repo: string;
  head: string;
  /** Alle zu diesem Zeitpunkt schon geänderten Dateien. */
  dateien: Map<string, DateiStand>;
}

function vorstandOrdner(root: string): string {
  return path.join(configDir(root), 'git-vorstand');
}

/** Dateiname aus der Kennung des Aufrufs; der Aufruf selbst steht nicht darin. */
function vorstandDatei(root: string, aufruf: string): string {
  const name = createHash('sha256').update(aufruf).digest('hex').slice(0, 40);
  return path.join(vorstandOrdner(root), `${name}.json`);
}

function raeumeAuf(ordner: string): void {
  for (const name of readdirSync(ordner)) {
    const pfad = path.join(ordner, name);
    const s = lstat(pfad);
    if (s !== null && Date.now() - Number(s.mtimeMs) > VERFALL_MS) rmSync(pfad, { force: true });
  }
}

/**
 * Hält den Stand vor einer Aktion fest. Außerhalb eines Git-Projekts und bei zu vielen
 * offenen Änderungen geschieht nichts; der Beleg sagt dann, dass der Vergleich fehlt.
 */
export function merkeVorstand(root: string, aufruf: string, cwd: string): void {
  const zeitpunkt = Date.now();
  const repo = repoRoot(cwd);
  if (repo === null) return;
  const status = readStatus(repo, root);
  if (status === null || status.dateien.size > MAX_GEAENDERTE_DATEIEN) return;
  const budget = { bytes: MAX_PRUEFSUMMEN_GESAMT };
  const dateien = [...status.dateien.keys()].map((pfad) => [
    pfad,
    dateiStand(path.join(repo, pfad), budget),
  ]);
  const vorstand = { zeitpunkt, repo, head: status.head, dateien };
  const ordner = vorstandOrdner(root);
  ordnerAnlegen(ordner);
  raeumeAuf(ordner);
  writeDateiSicher(vorstandDatei(root, aufruf), JSON.stringify(vorstand));
}

/** Holt den gemerkten Stand ab und löscht ihn. `null`, wenn es keinen gibt. */
export function holeVorstand(root: string, aufruf: string): GitVorstand | null {
  const datei = vorstandDatei(root, aufruf);
  try {
    const text = readFileSync(datei, 'utf8');
    rmSync(datei, { force: true });
    const roh = JSON.parse(text) as Omit<GitVorstand, 'dateien'> & {
      dateien: [string, DateiStand][];
    };
    return { ...roh, dateien: new Map(roh.dateien) };
  } catch {
    return null;
  }
}
