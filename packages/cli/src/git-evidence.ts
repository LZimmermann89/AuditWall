/**
 * git-evidence.ts: Dateiänderungen einer Aktion als Beleg.
 *
 * Vor einer Aktion merkt sich der Hook den Stand des Git-Projekts
 * (`git-snapshot.ts`), danach vergleicht er. Der Beleg nennt die Dateien, die in
 * dieser Zeit neu, geändert oder gelöscht wurden, und zeigt die geänderten Stellen
 * als `evidence/diffs/<event_id>.diff`. Fehlt der Stand vor der Aktion, zeigt er
 * alles seit dem letzten Commit und sagt das auch.
 *
 * Grenzen, die im Beleg selbst stehen:
 *   - Er zeigt, was sich WÄHREND der Aktion geändert hat, nicht wer es war. Von Hand
 *     oder durch andere Programme gleichzeitig Geändertes steht mit darin.
 *   - War eine Datei schon vorher geändert, enthält ihr Diff auch diesen Teil. Den
 *     früheren Inhalt hebt AuditWall nicht auf.
 *   - Von Git ausgeschlossene Dateien (`.gitignore`) und Orte außerhalb des Projekts
 *     fehlen.
 *
 * Es laufen nur lesende, lokale Git-Kommandos ohne Shell. Ein Ordner ohne Git liefert
 * leere Felder, nie einen Fehler.
 */

import { lstatSync, readFileSync, readlinkSync } from 'node:fs';
import path from 'node:path';

import {
  changesFiles,
  runsCommands,
  writeDateiSicher,
  type GitFileChange,
  type RedactionMode as ConfigRedactionMode,
} from '@auditwall/audit-store';
import { isSecretToRead } from '@auditwall/policy-engine';
import { redactText, type RedactionFinding } from '@auditwall/redactor';

import {
  git,
  istAnders,
  readStatus,
  repoRoot,
  seitdemBeruehrt,
  vorhanden,
  type GitStatus,
  type GitVorstand,
} from './git-snapshot.js';

/** Höchstens so viele Dateien nennt ein Beleg; die Gesamtzahl steht daneben. */
export const MAX_DATEIEN = 200;
/** Höchstlänge eines Diffs in Zeichen. */
export const MAX_DIFF_ZEICHEN = 1024 * 1024;
/** Größere neue Dateien nennt der Beleg nur. */
const MAX_NEUE_DATEI_BYTES = 256 * 1024;

/**
 * Wird nach diesem Werkzeug der Git-Stand als Beleg erfasst? Ja nach Dateiänderungen und
 * Kommandos: Der Diff zeigt auch Änderungen, die der Agent selbst nicht meldet.
 */
export function needsGitEvidence(toolName: string): boolean {
  return changesFiles(toolName) || runsCommands(toolName);
}

/** Erfasste Git-Evidenz eines Tool-Calls (leere Felder ⇒ kein Repo). */
export interface GitEvidence {
  repo_root: string;
  branch: string;
  head_before: string;
  head_after: string;
  /** Relativer Pfad des abgelegten Diffs oder `''` (kein Diff/kein Repo). */
  diff_ref: string;
  /** Womit verglichen wurde; fehlt außerhalb eines Git-Projekts. */
  compared_to?: 'before-action' | 'last-commit';
  /** Die betroffenen Dateien, höchstens {@link MAX_DATEIEN}; fehlt im Minimalmodus. */
  files?: GitFileChange[];
  /** Zahl aller betroffenen Dateien. */
  files_total?: number;
}

/** Ergebnis von {@link captureGitEvidence}: Evidenz + Redaktionsfunde des Diffs. */
export interface GitEvidenceResult {
  evidence: GitEvidence;
  /** Im Diff redigierte Fundstellen (für redactions.jsonl); nie das Secret selbst. */
  findings: RedactionFinding[];
}

/** Leere Evidenz (kein Git-Repo oder Git nicht verfügbar). */
export function emptyGitEvidence(): GitEvidence {
  return { repo_root: '', branch: '', head_before: '', head_after: '', diff_ref: '' };
}

/** Optionen für {@link captureGitEvidence}. */
export interface CaptureGitEvidenceOptions {
  /** Arbeitsverzeichnis des Tool-Calls (aus dem Hook-Payload). */
  cwd: string;
  /** Audit-Root; was darunter liegt, gehört nicht zur Aktion. */
  root: string;
  /** Session-Ordner, unter dem `evidence/diffs/` liegt. */
  sessionDir: string;
  /** Event-ID des Tool-Post-Events (Dateiname des Diffs). */
  eventId: string;
  /**
   * Redaktionsmodus der Session: 1 speichert weder Dateinamen noch Diff, nur die
   * Anzahl; 2 und 3 redigieren den Diff vor dem Ablegen.
   */
  redactionMode: ConfigRedactionMode;
  /** Stand direkt vor der Aktion oder `null`, wenn er fehlt. */
  vorstand: GitVorstand | null;
}

/** Eine betroffene Datei; `neuFuerGit` heißt: Git kennt sie noch nicht. */
interface Aenderung extends GitFileChange {
  neuFuerGit: boolean;
}

/** Dateien, die im Arbeitsordner anders sind als im Commit `basis`: Pfad zu Art (A, M, D …). */
function unterschiedeZu(repo: string, basis: string): Map<string, string> | null {
  const ausgabe = git(repo, ['diff', '--name-status', '-z', '--no-renames', basis]);
  if (ausgabe === null) return null;
  const teile = ausgabe.split('\0');
  const unterschiede = new Map<string, string>();
  for (let i = 0; i + 1 < teile.length; i += 2) {
    unterschiede.set(teile[i + 1] ?? '', teile[i] ?? '');
  }
  return unterschiede;
}

function art(vorher: boolean, nachher: boolean): GitFileChange['change'] {
  if (!nachher) return 'deleted';
  return vorher ? 'modified' : 'created';
}

/** Was hat sich zwischen dem Vorstand und jetzt geändert? */
function seitVorstand(
  vorstand: GitVorstand,
  unterschiede: ReadonlyMap<string, string>,
  jetzt: GitStatus,
): Aenderung[] {
  const { repo } = vorstand;
  const aenderungen: Aenderung[] = [];
  for (const [pfad, vorher] of vorstand.dateien) {
    const voll = path.join(repo, pfad);
    if (!istAnders(vorher, voll)) continue;
    aenderungen.push({
      path: pfad,
      change: art(vorher.merkmale !== '', vorhanden(voll)),
      changed_before: true,
      neuFuerGit: jetzt.dateien.get(pfad) === true,
    });
  }
  // Alle übrigen Dateien entsprachen vorher dem letzten Commit.
  for (const [pfad, status] of unterschiede) {
    if (vorstand.dateien.has(pfad) || jetzt.dateien.get(pfad) === true) continue;
    aenderungen.push({
      path: pfad,
      change: art(status !== 'A', vorhanden(path.join(repo, pfad))),
      neuFuerGit: false,
    });
  }
  // Für Git unbekannte Dateien. Manche gab es schon: Sie waren ausgeschlossen, bis
  // `.gitignore` sich änderte, oder Git führt sie seit eben nicht mehr.
  const ausschlussGeaendert = [...unterschiede.keys(), ...jetzt.dateien.keys()].some(
    (pfad) => path.posix.basename(pfad) === '.gitignore',
  );
  for (const [pfad, unbekannt] of jetzt.dateien) {
    if (!unbekannt || vorstand.dateien.has(pfad)) continue;
    const gabEs = unterschiede.has(pfad);
    if (
      (gabEs || ausschlussGeaendert) &&
      !seitdemBeruehrt(path.join(repo, pfad), vorstand.zeitpunkt)
    )
      continue;
    aenderungen.push({
      path: pfad,
      change: gabEs ? 'modified' : 'created',
      neuFuerGit: true,
    });
  }
  return aenderungen;
}

/** Ohne Vorstand: alles, was vom letzten Commit abweicht. */
function seitCommit(
  repo: string,
  unterschiede: ReadonlyMap<string, string>,
  jetzt: GitStatus,
): Aenderung[] {
  const aenderungen: Aenderung[] = [];
  for (const [pfad, status] of unterschiede) {
    if (jetzt.dateien.get(pfad) === true) continue;
    aenderungen.push({
      path: pfad,
      change: art(status !== 'A', vorhanden(path.join(repo, pfad))),
      neuFuerGit: false,
    });
  }
  for (const [pfad, unbekannt] of jetzt.dateien) {
    if (unbekannt) aenderungen.push({ path: pfad, change: 'created', neuFuerGit: true });
  }
  return aenderungen;
}

/** Schreibt Pfade mit Zeilenumbruch und Ähnlichem in Anführungszeichen, wie Git es tut. */
function imDiff(pfad: string): string {
  return /[\p{Cc}"\\]/u.test(pfad) ? JSON.stringify(pfad) : pfad;
}

/** Diff einer Datei, die Git noch nicht kennt, oder der Grund, warum er fehlt. */
function neueDatei(repo: string, pfad: string): { diff: string } | { grund: string } {
  const voll = path.join(repo, pfad);
  try {
    const s = lstatSync(voll);
    const verweis = s.isSymbolicLink();
    if (!verweis && !s.isFile()) return { grund: 'eigenes Git-Projekt oder Sonderdatei' };
    if (s.size > MAX_NEUE_DATEI_BYTES) return { grund: `${s.size} Bytes groß` };
    const modus = verweis ? '120000' : (s.mode & 0o111) === 0 ? '100644' : '100755';
    const kopf = `diff --git ${imDiff(`a/${pfad}`)} ${imDiff(`b/${pfad}`)}\nnew file mode ${modus}\n`;
    const inhalt = verweis ? Buffer.from(readlinkSync(voll)) : readFileSync(voll);
    if (inhalt.length === 0) return { diff: kopf };
    if (inhalt.includes(0)) return { grund: 'kein Text' };
    const zeilen = inhalt.toString('utf8').split('\n');
    const mitEnde = zeilen.at(-1) === '';
    if (mitEnde) zeilen.pop();
    return {
      diff:
        `${kopf}--- /dev/null\n+++ ${imDiff(`b/${pfad}`)}\n@@ -0,0 +1,${zeilen.length} @@\n` +
        `${zeilen.map((zeile) => `+${zeile}\n`).join('')}` +
        `${mitEnde ? '' : '\\ No newline at end of file\n'}`,
    };
  } catch {
    return { grund: 'nicht lesbar' };
  }
}

/** Erklärt im Beleg selbst, was er zeigt. */
function kopfzeilen(aenderungen: readonly Aenderung[], mitVorstand: boolean): string[] {
  if (!mitVorstand) {
    return [
      'Der Stand vor der Aktion ist nicht bekannt. Dieser Beleg zeigt alles, was vom letzten',
      'Commit abweicht, auch früher oder von Hand Geändertes.',
    ];
  }
  const zeilen = [
    'Dieser Beleg zeigt, was sich zwischen Beginn und Ende der Aktion geändert hat. Auch was in',
    'dieser Zeit von Hand oder durch andere Programme geändert wurde, steht hier.',
  ];
  const frueher = aenderungen.filter((a) => a.changed_before && a.change !== 'deleted');
  if (frueher.length > 0) {
    zeilen.push(
      'Diese Dateien waren schon vor der Aktion geändert und nicht eingecheckt. Ihr Diff enthält',
      'auch die früheren Änderungen:',
      ...frueher.map((a) => `  ${imDiff(a.path)}`),
    );
  }
  return zeilen;
}

/** Baut den Text des Belegs: Erklärung, Diff bekannter Dateien, neue Dateien. */
function baueDiff(
  repo: string,
  basis: string,
  aenderungen: readonly Aenderung[],
  mitVorstand: boolean,
): string {
  const ohneInhalt: string[] = [];
  const bekannt: string[] = [];
  const neu: string[] = [];
  for (const { path: pfad, change, neuFuerGit } of aenderungen) {
    if (isSecretToRead(pfad)) {
      ohneInhalt.push(`${imDiff(pfad)} (kann Zugangsdaten enthalten)`);
    } else if (!neuFuerGit) {
      bekannt.push(pfad);
    } else if (change !== 'deleted') {
      const ergebnis = mitVorstand
        ? neueDatei(repo, pfad)
        : { grund: 'neu, Zeitpunkt nicht bekannt' };
      if ('diff' in ergebnis) neu.push(ergebnis.diff);
      else ohneInhalt.push(`${imDiff(pfad)} (${ergebnis.grund})`);
    }
  }
  const vonGit =
    bekannt.length === 0
      ? ''
      : git(repo, [
          '-c',
          'core.quotePath=false',
          'diff',
          '--no-color',
          '--no-ext-diff',
          '--no-textconv',
          '--no-renames',
          '--src-prefix=a/',
          '--dst-prefix=b/',
          basis,
          '--',
          ...bekannt,
        ]);
  if (vonGit === null)
    ohneInhalt.push(...bekannt.map((pfad) => `${imDiff(pfad)} (Diff nicht lesbar)`));

  const kopf = kopfzeilen(aenderungen, mitVorstand);
  if (ohneInhalt.length > 0) {
    kopf.push('Nur genannt, Inhalt nicht aufgenommen:', ...ohneInhalt.map((z) => `  ${z}`));
  }
  let rumpf = `${vonGit === null || vonGit === '' ? '' : `${vonGit}\n`}${neu.join('')}`;
  if (rumpf.length > MAX_DIFF_ZEICHEN) {
    rumpf = rumpf.slice(0, rumpf.lastIndexOf('\n', MAX_DIFF_ZEICHEN) + 1);
    kopf.push(`Gekürzt: Der Diff ist länger als ${MAX_DIFF_ZEICHEN} Zeichen.`);
  }
  return `${kopf.map((zeile) => `# ${zeile}\n`).join('')}\n${rumpf}`;
}

/**
 * Beginnt eine Zeile mit einem Geheimnis, verschwindet beim Redigieren auch das `+` oder
 * `-` davor, und die Zeile sähe unverändert aus. Stellt das Zeichen wieder her.
 */
function mitVorzeichen(roh: string, redigiert: string): string {
  const vorher = roh.split('\n');
  const nachher = redigiert.split('\n');
  if (vorher.length !== nachher.length) return redigiert;
  return nachher
    .map((zeile, i) => {
      const zeichen = vorher[i]?.charAt(0) ?? '';
      const fehlt = (zeichen === '+' || zeichen === '-') && !zeile.startsWith(zeichen);
      return fehlt ? `${zeichen}${zeile}` : zeile;
    })
    .join('\n');
}

/**
 * Erfasst die Dateiänderungen einer Aktion. Ist `cwd` kein Git-Projekt (oder fehlt
 * `git`), kommt die leere Evidenz zurück, nie ein Fehler.
 *
 * Der Diff wird vor dem Ablegen mit dem Secret-Scanner redigiert und gehärtet
 * geschrieben. Gemeldete Fundstellen wandern über den Aufrufer in
 * `redactions.jsonl` (nie das Secret selbst).
 */
export function captureGitEvidence(options: CaptureGitEvidenceOptions): GitEvidenceResult {
  const { cwd, root, sessionDir, eventId, redactionMode, vorstand } = options;
  const findings: RedactionFinding[] = [];
  // Ein Kommando kann den Ordner gewechselt haben: Es gilt das Projekt vom Beginn.
  const repo = vorstand?.repo ?? repoRoot(cwd);
  const jetzt = repo === null ? null : readStatus(repo, root);
  if (repo === null || jetzt === null) {
    return { evidence: emptyGitEvidence(), findings };
  }

  // Ohne Commit vergleicht Git mit dem leeren Stand.
  const headVorher = vorstand?.head ?? jetzt.head;
  const basis =
    headVorher !== '' ? headVorher : (git(repo, ['hash-object', '-t', 'tree', '/dev/null']) ?? '');
  const evidence: GitEvidence = {
    repo_root: repo,
    branch: jetzt.branch,
    head_before: headVorher,
    head_after: jetzt.head,
    diff_ref: '',
  };
  const unterschiede = unterschiedeZu(repo, basis);
  // Kein Vergleich möglich: Der Beleg behauptet dann auch nicht, es sei nichts geändert.
  if (unterschiede === null) return { evidence, findings };
  const aenderungen = (
    vorstand === null
      ? seitCommit(repo, unterschiede, jetzt)
      : seitVorstand(vorstand, unterschiede, jetzt)
  ).sort((a, b) => (a.path < b.path ? -1 : 1));
  const genannt = aenderungen.slice(0, MAX_DATEIEN);

  evidence.compared_to = vorstand === null ? 'last-commit' : 'before-action';
  evidence.files_total = aenderungen.length;
  // Modus 1 (Minimal): nur Metadaten, weder Dateinamen noch Inhalt.
  if (redactionMode === 1 || genannt.length === 0) {
    return { evidence, findings };
  }
  evidence.files = genannt.map(({ path: pfad, change, changed_before }) => ({
    path: pfad,
    change,
    ...(changed_before === true ? { changed_before } : {}),
  }));

  const relativ = path.posix.join('evidence', 'diffs', `${eventId}.diff`);
  const diff = baueDiff(repo, basis, genannt, vorstand !== null);
  const redigiert = redactText(diff, 'standard');
  for (const fund of redigiert.findings) {
    findings.push({ ...fund, location: relativ });
  }
  try {
    const ziel = path.join(sessionDir, 'evidence', 'diffs', `${eventId}.diff`);
    writeDateiSicher(ziel, mitVorzeichen(diff, redigiert.redacted));
    evidence.diff_ref = relativ;
  } catch {
    // Konnte der Diff nicht abgelegt werden (z. B. Symlink-Schutz), bleibt
    // diff_ref leer; die übrigen Git-Metadaten bleiben erhalten.
  }
  return { evidence, findings };
}

/** Aktueller HEAD-Commit des Arbeitsverzeichnisses (oder `null`). Für Repo-Hash. */
export function currentHead(cwd: string): string | null {
  const head = git(cwd, ['rev-parse', '--verify', '--quiet', 'HEAD']);
  return head === null || head === '' ? null : head;
}
