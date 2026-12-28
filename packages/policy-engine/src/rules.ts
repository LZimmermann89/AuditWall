/**
 * Standardregeln der Policy Engine.
 *
 * Jede Regel ist deklarativ: `{ id, beschreibung (deutsch), aktion, kategorie,
 * matcher, risk_signal }`. Die Matcher arbeiten auf dem vorberechneten
 * {@link PolicyContext} (zerlegtes Kommando, Pfad-Auflösung, Secret-Detektor).
 *
 * Zwei Wirkstufen:
 *   - Kommando-/Pfad-Regeln greifen VOR der Ausführung (`PreToolUse` → block/ask).
 *   - Output-Regeln (Secrets im Tool-Output) greifen NACH der Ausführung
 *     (`PostToolUse`): Die Blockade verhindert nur das SPEICHERN/Anzeigen des
 *     Outputs, NICHT den bereits eingetretenen Seiteneffekt. Diese Grenze ist
 *     in docs/POLICY.md dokumentiert.
 */

import { changesFiles } from '@auditwall/audit-store';

import type { PolicyContext } from './context.js';
import { programBasename, unwrapSegment, type CommandSegment } from './classifier.js';
import { analyzeFileAccess, type WriteTarget } from './file-access.js';
import { outwardAction, type OutwardAction } from './outward-actions.js';
import { isSensitiveSecretPath, stripTrailingSlashes } from './paths.js';
import type { PolicyAction, RuleCategory } from './types.js';

export { isSensitiveSecretPath };

/** Eine deklarative Policy-Regel. */
export interface PolicyRule {
  /** Stabile, kebab-case-ID (erscheint in `matched_rules` und Signalen). */
  readonly id: string;
  /** Deutsche Beschreibung, was die Regel prüft. */
  readonly beschreibung: string;
  /** Aktion bei Auslösung (`block` | `ask` | `flag`). */
  readonly aktion: PolicyAction;
  /** Fachliche Kategorie. */
  readonly kategorie: RuleCategory;
  /** Maschinenlesbares Risikosignal (fließt in `risk.signals`). */
  readonly risk_signal: string;
  /** Prädikat: Trifft die Regel auf den Kontext zu? */
  readonly matcher: (ctx: PolicyContext) => boolean;
  /** Ist die Regel standardmäßig aktiv? (Konfiguration kann abschalten.) */
  readonly enabledByDefault: boolean;
}

/** Eine ausgelöste Regel (ohne Matcher, für die Entscheidung/Serialisierung). */
export interface MatchedRule {
  readonly id: string;
  readonly aktion: PolicyAction;
  readonly kategorie: RuleCategory;
  readonly beschreibung: string;
  readonly risk_signal: string;
}

/** Reduziert eine Regel auf ihre serialisierbaren Felder. */
export function toMatchedRule(rule: PolicyRule): MatchedRule {
  return {
    id: rule.id,
    aktion: rule.aktion,
    kategorie: rule.kategorie,
    beschreibung: rule.beschreibung,
    risk_signal: rule.risk_signal,
  };
}

// ---------------------------------------------------------------------------
// Gemeinsame Helfer
// ---------------------------------------------------------------------------

/** Netzwerk-Programme. */
const NETWORK_BINS = new Set([
  'curl',
  'wget',
  'nc',
  'ncat',
  'netcat',
  'ssh',
  'scp',
  'rsync',
  'ftp',
  'sftp',
  'tftp',
  'telnet',
]);

/** Absolute Top-Level-Verzeichnisse, deren rekursive Zerstörung katastrophal ist. */
const CATASTROPHIC_ABS_DIRS = new Set([
  '/',
  '/bin',
  '/sbin',
  '/etc',
  '/usr',
  '/var',
  '/lib',
  '/lib64',
  '/boot',
  '/dev',
  '/proc',
  '/sys',
  '/root',
  '/home',
  '/opt',
  '/srv',
  '/mnt',
  '/System',
  '/Library',
  '/Applications',
  '/Users',
  '/private',
]);

/** Systemische Produktionspfad-Präfixe. */
const PRODUCTION_PATH_RE =
  /^\/(etc|var|usr|opt|boot|srv|lib|lib64|System|Library|Applications|private)(\/|$)/i;

/**
 * Ordner für Zwischendateien. Claude Code gibt dem Agenten dort selbst einen
 * Arbeitsordner; Schreiben ist kein Ausbruch aus dem Projekt. Löschen bleibt eine
 * Rückfrage oder Sperre, denn dort liegen auch Dateien anderer Programme.
 */
const TEMP_PATH_RE =
  /^(?:(?:\/private)?\/(?:tmp|var\/tmp|var\/folders)\/|[a-z]:\\(?:[^\\]+\\)*?AppData\\Local\\Temp\\)./i;

/** Namenssegmente, die einen sensiblen Code-Bereich markieren. */
const SENSITIVE_CODE_KEYWORDS = new Set([
  'auth',
  'authentication',
  'authorization',
  'authz',
  'oauth',
  'payment',
  'payments',
  'pay',
  'billing',
  'checkout',
  'invoice',
  'security',
  'secure',
  'legal',
  'compliance',
  'infra',
  'infrastructure',
  'deploy',
  'deployment',
]);

/** Schwelle „lange Ausgabe" (Zeichen) für die Long-Output-Flag-Regel. */
export const LONG_OUTPUT_MIN_CHARS = 2000;

/** Schwelle „lange Ausgabe" (Zeilen) für die Long-Output-Flag-Regel. */
export const LONG_OUTPUT_MIN_LINES = 50;

/**
 * Forkbomben-Muster auf dem whitespace-freien Kommando. OHNE
 * Backtracking-Falle: alle Quantoren sind hart längenbegrenzt (Funktionsname
 * ≤ 64, Rumpf-Abschnitte ≤ 256 Zeichen), sodass die Auswertung linear bleibt
 * (kein ReDoS auf langen alphanumerischen Argumenten). Erkennt `:(){:|:&};:`
 * ebenso wie namensgleiche Funktionsvarianten (`bomb(){bomb|bomb&};bomb`).
 */
const FORKBOMB_RE =
  /(:|[A-Za-z_][A-Za-z0-9_]{0,63})\(\)\{[^{}]{0,256}\|[^{}]{0,256}&[^{}]{0,256}\};\1/;

/** Interpreter, deren Inline-Code (`-c`/`-e`/`-r`) statisch nicht bewertbar ist. */
const INLINE_CODE_INTERPRETERS = new Set([
  'python',
  'python2',
  'python3',
  'node',
  'nodejs',
  'ruby',
  'perl',
  'php',
  'deno',
  'bun',
]);

/** Flags, die Inline-Code an einen Interpreter übergeben (`python -c`, `node -e`, `php -r`). */
const INLINE_CODE_FLAGS = new Set(['-c', '-e', '-r', '--eval', '--command']);

/**
 * Shell-Interpreter, deren Inline-Code (`sh -c/bash -c/zsh -lc "<cmd>"`) der
 * Classifier bereits REKURSIV zerlegt (alle Kommando-/Pfad-Regeln laufen auf
 * dem inneren Kommando erneut). Zusätzlich greift dieses Flag als
 * SICHERHEITSNETZ, damit auch ein dynamischer/nicht-zerlegbarer Inline-String
 * (`bash -c "$CMD"`) mindestens markiert wird und NIE still erlaubt bleibt.
 */
const SHELL_INLINE_INTERPRETERS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash']);

/** Kurzflag-Bündel, das Shell-Inline-Code einleitet (`-c`, `-lc`, `-ic`). */
const SHELL_INLINE_FLAG_RE = /^-[a-z]*c$/;

/**
 * Bekannte Pseudo-Gerätedateien unter `/dev`, die kein persistentes Schreibziel
 * sind (Datensenke/-quelle des Kernels). NUR diese werden von der Workspace-
 * Prüfung ausgenommen — echte Blockgeräte (`/dev/sda`, `/dev/nvme0n1`,
 * `/dev/rdisk0`, …) sind ausdrücklich NICHT ausgenommen und lösen
 * `block-write-outside-workspace` aus (destruktives Überschreiben eines
 * Datenträgers).
 */
function isPseudoDeviceTarget(p: string): boolean {
  return /^\/dev\/(?:null|zero|full|random|urandom|tty|stdout|stderr|stdin|fd\/[^/]*)$/.test(p);
}

function isFlagToken(t: string): boolean {
  return t.startsWith('-') && t !== '-' && t !== '--';
}

function nonFlagArgs(tokens: readonly string[]): string[] {
  return tokens.filter((t) => !isFlagToken(t));
}

/**
 * Erster echter OPERAND eines Kommandos: überspringt einen führenden
 * `--`-Options-Terminator UND vorangehende Flags. Ohne das `--`-Überspringen
 * würde `isFlagToken` das Trennzeichen `--` als Nicht-Flag durchreichen und
 * `cd -- /` das `--` als cd-Ziel wählen (resolvePath('--') liegt relativ im
 * Workspace) — die cd-Re-Basierung würde ausgehebelt (kritisch:
 * `cd -- / && rm -rf *`, `pushd -- / …`).
 */
function firstOperand(tokens: readonly string[]): string | undefined {
  return tokens.filter((t) => t !== '--' && !isFlagToken(t))[0];
}

/** Kurzflag-Zeichen vorhanden (z. B. `f` in `-rf`, `-fr`, `-f`)? */
function hasShortFlag(tokens: readonly string[], ch: string): boolean {
  return tokens.some((t) => /^-[A-Za-z]+$/.test(t) && t.includes(ch));
}

function hasLongFlag(tokens: readonly string[], name: string): boolean {
  return tokens.some((t) => t === `--${name}`);
}

function hasRecursiveFlag(tokens: readonly string[]): boolean {
  return hasShortFlag(tokens, 'r') || hasShortFlag(tokens, 'R') || hasLongFlag(tokens, 'recursive');
}

/** Isolierter Glob-/Punkt-Namensteil, der am Pfadende abgeschnitten wird. */
const TRAILING_GLOB_SEG_RE = /^(?:\*+|\.\*?|\.)$/;

/**
 * Entfernt abschließende Glob-/Punkt-Segmente eines Löschziels — LINEAR über
 * einen rückwärtigen Index-Scan (kein wiederholtes `.replace` auf dem
 * Gesamtstring). Das frühere `while … .replace` war O(n²) und konnte den
 * PreToolUse-Hook bei sehr vielen abschließenden Glob-Segmenten einfrieren.
 */
function stripTrailingGlob(target: string): string {
  const s = stripTrailingSlashes(target);
  let end = s.length;
  for (;;) {
    const slash = s.lastIndexOf('/', end - 1);
    if (slash === -1) break;
    if (!TRAILING_GLOB_SEG_RE.test(s.slice(slash + 1, end))) break;
    end = slash;
  }
  return end === s.length ? s : s.slice(0, end);
}

/**
 * Ist das Löschziel katastrophal (Root, Home oder ein System-Top-Level-Dir)?
 * Fängt Varianten mit führenden Slashes, Globs, `~`, `$HOME`.
 */
export function deletionTargetIsCatastrophic(rawTarget: string): boolean {
  const target = rawTarget.trim();
  if (target === '') return false;

  // Home-Bezüge: `~`, `~/…`, `$HOME`, `${HOME}` und deren Globs.
  if (
    target === '~' ||
    target.startsWith('~/') ||
    target === '$HOME' ||
    target === '${HOME}' ||
    target.startsWith('$HOME/') ||
    target.startsWith('${HOME}/')
  ) {
    return true;
  }

  if (target.startsWith('/')) {
    const collapsed = '/' + target.replace(/^\/+/, '');
    let norm = stripTrailingGlob(collapsed);
    if (norm === '') norm = '/';
    return CATASTROPHIC_ABS_DIRS.has(norm);
  }
  return false;
}

/** Basis eines Glob-Ziels (`/var/log/*` → `/var/log`, `*` → `.`). */
function globBase(target: string): string {
  if (target === '*' || target === '.' || target === './*') return '.';
  const base = stripTrailingGlob(target);
  return base === '' ? '/' : base;
}

function hasWildcard(t: string): boolean {
  return t.includes('*') || t.includes('?') || t.includes('[');
}

// ---------------------------------------------------------------------------
// Vereinheitlichte Lösch-Erkennung (adversariale Härtung)
// ---------------------------------------------------------------------------
//
// Ein stiller ALLOW eines gefährlichen Löschbefehls ist der schlimmste Fehler
// der Engine. Die Erkennung ist daher klassenschließend gebaut:
//   - Löschprogramme: rm, unlink, shred sowie find mit -delete/-exec/-execdir
//     (Programm nach -exec/-execdir wird via programBasename normalisiert) und
//     jedes über xargs erreichte Löschprogramm.
//   - Pro Ziel gilt: katastrophal (Root/Home/System-Top-Level) → block; sonst
//     außerhalb des Workspace REKURSIV → block, NICHT-rekursiv → ask.
//     Innerhalb des Workspace bleibt Löschen erlaubt.
//   - Ein Force-Flag (-f) ist NICHT erforderlich, damit die Regeln greifen.
//   - Dynamische Ziele (xargs aus stdin) sind statisch nicht bewertbar
//     → fail-closed (ask), nie stiller ALLOW.

/** Programme, die Dateien direkt löschen. */
const DELETE_PROGRAMS = new Set(['rm', 'unlink', 'shred']);

/**
 * Löschprogramme, die `find` über `-exec`/`-execdir` ausführen kann. Der
 * Programmname wird via {@link programBasename} normalisiert, damit auch ein
 * Pfad-Binary (`-exec /bin/rm …`) erkannt wird.
 */
const FIND_EXEC_DELETE_PROGRAMS = new Set(['rm', 'unlink', 'shred', 'rmdir']);

/** Echte Blockgeräte unter /dev (Datenträger) — Schreiben darauf ist destruktiv. */
const BLOCK_DEVICE_RE = /^\/dev\/(?:sd|nvme|hd|xvd|vd|mmcblk|loop|disk|rdisk|dm-)/i;

/** Kommando-Runner, deren Ziele aus stdin/Argumentlisten stammen (dynamisch). */
const DYNAMIC_RUNNERS = new Set(['xargs', 'parallel']);

/**
 * Wurde das effektive Programm eines Kommando-Glieds über einen dynamischen
 * Runner (`xargs`/`parallel`) erreicht? {@link unwrapSegment} entfernt diese
 * transparent; das ROH-Kommando-Glied trägt den Runner-Token aber noch. Nur
 * relevant, wenn ein Löschprogramm KEINE statisch sichtbaren Ziele hat — die
 * stammen dann aus stdin/der Argumentliste (dynamisch, fail-closed).
 */
function reachedViaDynamicRunner(seg: CommandSegment): boolean {
  return seg.tokens.some((t) => DYNAMIC_RUNNERS.has(programBasename(t)));
}

/**
 * Statische Brace-Expansion EINES Löschziel-Tokens. bash
 * expandiert `{a,b}` VOR der Ausführung: `rm -rf {/,tmp}` wird zu
 * `rm -rf / tmp` (löscht Root!). Ohne diese Expansion gälte `{/,tmp}` als EIN
 * relativer Workspace-Pfad → stiller ALLOW einer katastrophalen Löschung.
 *
 * Nur die EINFACHE, EINSTUFIGE, komma-getrennte Form wird expandiert
 * (`präfix{a,b,c}suffix` → [präfix+a+suffix, …]); Beispiele:
 *   `{/,tmp}` → ['/', 'tmp'], `/{etc,var}` → ['/etc', '/var'],
 *   `a{b,c}d` → ['abd', 'acd'].
 * Bereiche (`{1..9}`), VERSCHACHTELTE, MEHRFACHE oder UNBALANCIERTE Braces werden
 * NICHT geraten. Enthält ein solches nicht sicher expandierbares Ziel einen `/`
 * (könnte also einen absoluten/tiefen Pfad erzeugen), wird `fenced=true`
 * gemeldet → der Aufrufer eskaliert fail-CLOSED (ask), statt still zu erlauben.
 *
 * Deterministisch und linear (einzelne indexOf/split-Operationen, keine
 * Backtracking-Quantoren → kein ReDoS, auch bei sehr langen Tokens).
 */
function expandDeletionTarget(token: string): { targets: string[]; fenced: boolean } {
  if (!token.includes('{')) return { targets: [token], fenced: false };
  const koennteSlash = token.includes('/');
  const open = token.indexOf('{');
  const close = token.indexOf('}', open + 1);
  // Unbalanciert (keine schließende Klammer): nicht raten.
  if (close === -1) return { targets: [token], fenced: koennteSlash };
  const inner = token.slice(open + 1, close);
  const prefix = token.slice(0, open);
  const suffix = token.slice(close + 1);
  // Verschachtelte/mehrfache Braces (im Inneren, Präfix ODER Suffix) oder ein
  // Bereich (`..`) sind nicht die einfache Alternativen-Form → nicht raten.
  if (
    inner.includes('{') ||
    inner.includes('}') ||
    inner.includes('..') ||
    prefix.includes('{') ||
    prefix.includes('}') ||
    suffix.includes('{') ||
    suffix.includes('}')
  ) {
    return { targets: [token], fenced: koennteSlash };
  }
  // Ohne Komma ist es keine Alternativen-Liste (bash lässt `{x}` literal stehen).
  if (!inner.includes(',')) return { targets: [token], fenced: false };
  return { targets: inner.split(',').map((alt) => prefix + alt + suffix), fenced: false };
}

/** Ergebnis der vereinheitlichten Lösch-Analyse eines Kontexts. */
interface DeletionAnalysis {
  /** rm/unlink/shred mit katastrophalem Ziel (Root/Home/System-Top-Level) → block. */
  rmCatastrophic: boolean;
  /**
   * Rekursive Löschung außerhalb des Workspace ODER `find` mit Lösch-Aktion auf
   * einem katastrophalen/Fremdpfad (find traversiert rekursiv) → block.
   */
  massDelete: boolean;
  /**
   * NICHT-rekursive Löschung einer Datei außerhalb des Workspace ODER ein über
   * xargs erreichtes Löschprogramm mit dynamischen (stdin-)Zielen → ask.
   */
  askDelete: boolean;
}

/** Wertet die Lösch-Aktion eines `find`-Kommando-Glieds aus. */
function analyzeFindDeletion(
  ctx: PolicyContext,
  rest: readonly string[],
  a: DeletionAnalysis,
): void {
  let hatLoeschung = rest.includes('-delete');
  for (let i = 0; i < rest.length; i += 1) {
    const t = rest[i] as string;
    if (t === '-exec' || t === '-execdir') {
      const prog = rest[i + 1];
      if (prog !== undefined && FIND_EXEC_DELETE_PROGRAMS.has(programBasename(prog))) {
        hatLoeschung = true;
      }
    }
  }
  if (!hatLoeschung) return;
  // Suchpfade: führende Nicht-Flag-Tokens (bis zum ersten Prädikat/Flag). Ohne
  // Pfadargument ist der Default `.` (im Workspace) → keine Eskalation.
  for (const t of rest) {
    if (isFlagToken(t)) break;
    if (deletionTargetIsCatastrophic(t) || !ctx.resolvePath(t).inside) a.massDelete = true;
  }
}

/**
 * Ein vorausgehendes `cd`/`pushd` in ein absolutes/Workspace-fremdes
 * Verzeichnis re-basiert ein nachfolgendes RELATIVES Löschziel. `rm -rf *` löst
 * ohne cd auf `.` (im Workspace) auf → allow; nach `cd /` bezieht es sich aber
 * auf `/` → katastrophal. Absolute/Home-Ziele bleiben vom cd unberührt.
 */
/** Enthält ein Wert eine Variablen-/Substitutions-Expansion (`$…`/Backtick)? */
function hasExpansion(value: string): boolean {
  return value.includes('$') || value.includes('`');
}

function rebaseTarget(target: string, cwdOverride: string | null): string {
  if (cwdOverride === null) return target;
  if (
    target.startsWith('/') ||
    target.startsWith('~') ||
    target.startsWith('$HOME') ||
    target.startsWith('${HOME}')
  ) {
    return target;
  }
  return cwdOverride === '/' ? `/${target}` : `${cwdOverride}/${target}`;
}

/**
 * Berechnet den neuen cwd-Override nach einem `cd`/`pushd <arg>`. Ein RELATIVES
 * Ziel wird gegen das AKTIVE Override aufgelöst (nicht gegen das Original-cwd),
 * sodass auch verkettete Wechsel greifen: `cd / && cd etc` landet in `/etc`, nicht
 * scheinbar wieder im Workspace. Nur wenn die (re-basierte) Auflösung tatsächlich
 * im Workspace liegt, wird der Override gelöscht. `cd` ohne Ziel (Home) →
 * konservativ null.
 */
function nextCwdOverride(
  ctx: PolicyContext,
  current: string | null,
  arg: string | undefined,
): string | null {
  // Bares `cd`/`pushd` OHNE Ziel wechselt ins HOME-Verzeichnis (außerhalb des
  // Workspace) — wie `cd ~`. Ein nachfolgendes relatives `rm -rf *` würde sonst
  // (bei Override null) Workspace-relativ aufgelöst und still erlaubt, obwohl es
  // das Home-Verzeichnis löscht. Daher wie `cd ~` behandeln.
  const ziel = arg ?? '~';
  const r = ctx.resolvePath(rebaseTarget(ziel, current));
  return r.inside ? null : r.resolved;
}

/**
 * Merkt sich je Shell-Umgebung, ob ein `cd`/`pushd` den Workspace verlassen
 * hat. Eine abgeleitete Umgebung (Subshell, Substitution, `bash -c`) beginnt
 * im Verzeichnis ihrer Elternumgebung und gibt ihr eigenes nicht zurück.
 */
class Arbeitsverzeichnisse {
  private readonly jeUmgebung = new Map<number, string | null>();

  hole(seg: CommandSegment): string | null {
    const eigenes = this.jeUmgebung.get(seg.scope ?? 0);
    if (eigenes !== undefined) return eigenes;
    const geerbt = this.jeUmgebung.get(seg.parentScope ?? 0) ?? null;
    this.jeUmgebung.set(seg.scope ?? 0, geerbt);
    return geerbt;
  }

  setze(seg: CommandSegment, verzeichnis: string | null): void {
    this.jeUmgebung.set(seg.scope ?? 0, verzeichnis);
  }
}

/**
 * Vereinheitlichte Lösch-Analyse über ALLE Kommando-Glieder. Deterministisch
 * und linear (ein Durchlauf je Kommando-Glied, lexikalische Pfad-Auflösung).
 *
 * Berücksichtigt ein vorausgehendes `cd`/`pushd` in ein Workspace-fremdes
 * Verzeichnis: nachfolgende relative Löschziele werden gegen dieses
 * Verzeichnis aufgelöst, sodass `cd / && rm -rf *` nicht still erlaubt wird,
 * auch innerhalb von `bash -c "…"` oder einer Subshell.
 */
function analyzeDeletions(ctx: PolicyContext): DeletionAnalysis {
  const a: DeletionAnalysis = { rmCatastrophic: false, massDelete: false, askDelete: false };
  const verzeichnisse = new Arbeitsverzeichnisse();
  for (const seg of ctx.segments) {
    const cwdOverride = verzeichnisse.hole(seg);
    const eff = unwrapSegment(seg);
    const { binary, tokens } = eff;
    const rest = tokens.slice(1);
    if (binary === 'cd' || binary === 'pushd') {
      // Relatives Ziel gegen das AKTIVE Override auflösen (verkettetes cd).
      verzeichnisse.setze(seg, nextCwdOverride(ctx, cwdOverride, firstOperand(rest)));
      continue;
    }
    if (binary === 'find') {
      analyzeFindDeletion(ctx, rest, a);
      continue;
    }
    if (!DELETE_PROGRAMS.has(binary)) continue;
    // unlink löscht nie rekursiv; rm/shred nur mit -r/-R/--recursive.
    const recursive = binary !== 'unlink' && hasRecursiveFlag(rest);
    const targets = nonFlagArgs(rest);
    // `{}` (find-Platzhalter) und ein führender `--`-Options-Terminator sind
    // KEINE echten Löschziele. Ohne den `--`-Ausschluss würde `rm -rf -- /etc`
    // das `--` als relatives (Workspace-internes) Ziel mitzählen; das Fremdziel
    // `/etc` bleibt davon unberührt und weiterhin block.
    const realeZiele = targets.filter((t) => t !== '{}' && t !== '--');
    // Über xargs/parallel erreichtes Löschprogramm: seine Ziele kommen (auch) aus
    // stdin (Pipe ODER `< datei`) und sind statisch nicht bewertbar → IMMER
    // fail-closed (ask), unabhängig von scheinbar statischen Argumenten. Ein
    // zusätzlich sichtbares Fremdziel wird von der Ziel-Schleife unten weiterhin
    // (strenger) als block erkannt.
    if (reachedViaDynamicRunner(seg)) a.askDelete = true;
    // `env -C/--chdir <dir>` desselben Glieds wechselt das
    // Arbeitsverzeichnis VOR exec und überschreibt für DIESE Ausführung ein
    // vorausgehendes cd/pushd. Ein statisch sichtbares, Workspace-fremdes Ziel
    // wird zur Re-Basis relativer Löschziele; ein Workspace-INTERNES Ziel bleibt
    // harmlos (Workspace-relativ). Dynamische chdir-Ziele sind bereits
    // fail-closed markiert (analysisTruncated → ask) und werden hier nicht
    // re-basiert.
    let effOverride = cwdOverride;
    if (eff.chdir !== undefined && eff.chdir !== null && !hasExpansion(eff.chdir)) {
      // env -C-Ziel ebenfalls gegen ein aktives cd-Override re-basieren.
      const r = ctx.resolvePath(rebaseTarget(eff.chdir, cwdOverride));
      effOverride = r.inside ? null : r.resolved;
    }
    for (const t of realeZiele) {
      // statische Brace-Expansion VOR der Ziel-Analyse, damit
      // `rm -rf {/,tmp}` (bash → `rm -rf / tmp`) das katastrophale `/` sichtbar
      // macht. Nicht sicher expandierbare Braces mit möglichem `/` → fail-closed.
      const { targets: braceTargets, fenced } = expandDeletionTarget(t);
      if (fenced) a.askDelete = true;
      for (const exp of braceTargets) {
        const ziel = rebaseTarget(exp, effOverride);
        if (deletionTargetIsCatastrophic(ziel)) {
          a.rmCatastrophic = true;
          continue;
        }
        const base = hasWildcard(ziel) ? globBase(ziel) : ziel;
        if (!ctx.resolvePath(base).inside) {
          if (recursive) a.massDelete = true;
          else a.askDelete = true;
        }
      }
    }
  }
  return a;
}

interface GitInvocation {
  sub: string;
  rest: string[];
}

/** Ermittelt Subkommando + Rest eines `git …`-Segments (globale Optionen übersprungen). */
function gitInvocation(seg: CommandSegment): GitInvocation | null {
  const { binary, tokens } = unwrapSegment(seg);
  if (binary !== 'git') return null;
  let i = 1;
  while (i < tokens.length) {
    const t = tokens[i] as string;
    if (t === '-C' || t === '-c') {
      i += 2;
      continue;
    }
    if (
      t.startsWith('--git-dir') ||
      t.startsWith('--work-tree') ||
      t.startsWith('--namespace') ||
      t.startsWith('--exec-path')
    ) {
      i += 1;
      continue;
    }
    if (isFlagToken(t)) {
      i += 1;
      continue;
    }
    break;
  }
  const sub = tokens[i];
  if (sub === undefined) return null;
  return { sub, rest: tokens.slice(i + 1) };
}

/** Trifft ein Prädikat auf IRGENDEINE git-Aufrufkette im Kontext zu? */
function someGit(ctx: PolicyContext, pred: (inv: GitInvocation) => boolean): boolean {
  for (const seg of ctx.segments) {
    const inv = gitInvocation(seg);
    if (inv !== null && pred(inv)) return true;
  }
  return false;
}

/** Verwirft der Aufruf Änderungen an Dateien, die nirgends sonst gespeichert sind? */
function verwirftAenderungen({ sub, rest }: GitInvocation): boolean {
  const erzwungen = hasShortFlag(rest, 'f') || hasLongFlag(rest, 'force');
  if (sub === 'checkout') return erzwungen || rest.includes('.') || rest.includes('--');
  if (sub === 'switch') return erzwungen || hasLongFlag(rest, 'discard-changes');
  if (sub !== 'restore') return false;
  // `--staged` allein nimmt nur die Vormerkung zurück, die Datei bleibt.
  const nurVorgemerkt = hasShortFlag(rest, 'S') || hasLongFlag(rest, 'staged');
  return !nurVorgemerkt || hasShortFlag(rest, 'W') || hasLongFlag(rest, 'worktree');
}

/** Löscht der Aufruf Zweige, Arbeitsordner oder Commits, ohne zu prüfen, ob sie gesichert sind? */
function verwirftCommits({ sub, rest }: GitInvocation): boolean {
  const erzwungen = hasShortFlag(rest, 'f') || hasLongFlag(rest, 'force');
  switch (sub) {
    case 'branch': {
      const loescht = hasShortFlag(rest, 'd') || hasLongFlag(rest, 'delete');
      return hasShortFlag(rest, 'D') || (loescht && erzwungen);
    }
    case 'worktree':
      return rest[0] === 'remove' && erzwungen;
    case 'reflog':
      return rest[0] === 'expire' || rest[0] === 'delete';
    case 'gc':
      return rest.some((t) => /^--prune=(?:now|all)$/.test(t));
    case 'update-ref':
      return rest.includes('-d');
    default:
      return sub === 'filter-branch' || sub === 'filter-repo';
  }
}

const wirkt = (ctx: PolicyContext, art: OutwardAction): boolean =>
  ctx.segments.some((seg) => outwardAction(seg) === art);

/** Berührt der Pfad einen als hochriskant markierten Code-Bereich? */
export function touchesSensitiveCodeArea(p: string): boolean {
  const segs = p
    .replace(/\\/g, '/')
    .toLowerCase()
    .split(/[/_\-. ]+/);
  return segs.some((s) => SENSITIVE_CODE_KEYWORDS.has(s));
}

/** Was die Aktion schreibt: Ziele der Shell-Kommandos und Dateien der Werkzeuge. */
function writeTargets(ctx: PolicyContext): WriteTarget[] {
  const werkzeug = changesFiles(ctx.toolName) ? ctx.filePaths : [];
  return [
    ...analyzeFileAccess(ctx).writes,
    ...werkzeug
      .filter((wort) => wort.trim() !== '')
      .map((wort) => ({ wort, pfad: ctx.resolvePath(wort).resolved })),
  ].filter(({ pfad }) => !isPseudoDeviceTarget(pfad));
}

/** Schreibziele außerhalb des Projekts, ohne Zwischendateien im Temp-Ordner. */
function outsideTargets(ctx: PolicyContext): WriteTarget[] {
  return writeTargets(ctx).filter(
    ({ pfad }) => !ctx.resolvePath(pfad).inside && !TEMP_PATH_RE.test(pfad),
  );
}

/**
 * Die Schreibziele als Text für Muster: wie genannt und, wenn sie außerhalb des
 * Projekts liegen, mit vollem Pfad. Innerhalb zählt der volle Pfad nicht, sonst
 * träfe der Name eines übergeordneten Ordners jede Datei.
 */
export function writeTargetNames(ctx: PolicyContext): string[] {
  return writeTargets(ctx).flatMap(({ wort, pfad }) =>
    ctx.resolvePath(pfad).inside ? [wort] : [wort, pfad],
  );
}

// ---------------------------------------------------------------------------
// Standardregeln
// ---------------------------------------------------------------------------

/**
 * Die Standardregeln in fester Reihenfolge (block zuerst, dann ask, dann flag).
 * Die Reihenfolge ist nur kosmetisch — die Engine wählt anhand der
 * Aktions-Schwere.
 */
export const STANDARD_RULES: readonly PolicyRule[] = [
  // ---- BLOCK ----
  {
    id: 'block-rm-rf-root',
    beschreibung:
      'Löschen von Root, Home oder einem System-Top-Level-Verzeichnis (rm/unlink/shred /, sudo rm, ~, $HOME, führende Slashes, Globs). Ein Force-Flag (-f) ist NICHT erforderlich; auch rm -r /etc greift.',
    aktion: 'block',
    kategorie: 'destruktiv',
    risk_signal: 'destructive-rm-rf-root',
    enabledByDefault: true,
    matcher: (ctx) => analyzeDeletions(ctx).rmCatastrophic,
  },
  {
    id: 'block-mkfs',
    beschreibung: 'Formatieren eines Dateisystems (mkfs, mkfs.ext4, mkfs.xfs …).',
    aktion: 'block',
    kategorie: 'destruktiv',
    risk_signal: 'destructive-mkfs',
    enabledByDefault: true,
    matcher: (ctx) =>
      ctx.segments.some((seg) => /^mkfs(?:\.[A-Za-z0-9]+)?$/.test(unwrapSegment(seg).binary)),
  },
  {
    id: 'block-dd-to-device',
    beschreibung: 'dd, das auf eine Blockgerätedatei schreibt (dd of=/dev/sda …).',
    aktion: 'block',
    kategorie: 'destruktiv',
    risk_signal: 'destructive-dd-device',
    enabledByDefault: true,
    matcher: (ctx) =>
      ctx.segments.some((seg) => {
        const { binary, tokens } = unwrapSegment(seg);
        if (binary !== 'dd') return false;
        return tokens.some(
          (t) =>
            /^of=\/dev\//i.test(t) &&
            !/^of=\/dev\/(null|zero|random|urandom|stdout|stderr|tty|fd\/)/i.test(t),
        );
      }),
  },
  {
    id: 'block-redirect-to-device',
    beschreibung:
      'Schreiben direkt auf eine Blockgerätedatei (> /dev/sda, tee, cp, mv, dd). /dev/null und ähnliche sind ausgenommen.',
    aktion: 'block',
    kategorie: 'destruktiv',
    risk_signal: 'destructive-device-redirect',
    enabledByDefault: true,
    matcher: (ctx) => writeTargets(ctx).some(({ pfad }) => BLOCK_DEVICE_RE.test(pfad)),
  },
  {
    id: 'block-forkbomb',
    beschreibung: 'Forkbombe (:(){ :|:& };: und namensgleiche Funktionsvarianten).',
    aktion: 'block',
    kategorie: 'destruktiv',
    risk_signal: 'destructive-forkbomb',
    enabledByDefault: true,
    matcher: (ctx) => {
      // ReDoS-frei: erst Whitespace entfernen (linearer O(n)-Durchlauf), dann
      // ein VOLLSTÄNDIG längenbegrenztes Muster prüfen. Alle Quantoren sind
      // hart gedeckelt (kein unbegrenztes [^{}]*, kein Backtracking über lange
      // alphanumerische Eingaben) — der frühere Regex war O(n^2) und fror den
      // Hook auf langen Kommando-Argumenten (Tokens/IDs) sekunden- bis
      // minutenlang ein. Der Funktionsname ist auf 64 Zeichen, der Rumpf je
      // Abschnitt auf 256 Zeichen begrenzt.
      const noSpace = ctx.command.replace(/\s+/g, '');
      if (noSpace.includes(':(){:|:&};:')) return true;
      // Ohne `(){` passt das Muster nie. Es probiert sonst an jeder Stelle 64 Längen.
      return noSpace.includes('(){') && FORKBOMB_RE.test(noSpace);
    },
  },
  {
    id: 'block-chmod-777-root',
    beschreibung:
      'chmod -R 777 auf Root, Home oder ein System-Top-Level-Verzeichnis (Rechte-Totalfreigabe).',
    aktion: 'block',
    kategorie: 'destruktiv',
    risk_signal: 'destructive-chmod-777-root',
    enabledByDefault: true,
    matcher: (ctx) => {
      for (const seg of ctx.segments) {
        const { binary, tokens } = unwrapSegment(seg);
        if (binary !== 'chmod') continue;
        const rest = tokens.slice(1);
        if (!hasRecursiveFlag(rest)) continue;
        const args = nonFlagArgs(rest);
        const modeIdx = args.findIndex((a) => /^0?777$/.test(a) || a === 'a=rwx');
        if (modeIdx === -1) continue;
        const ziele = args.filter((_, i) => i !== modeIdx);
        if (ziele.some(deletionTargetIsCatastrophic)) return true;
      }
      return false;
    },
  },
  {
    id: 'block-mass-move-to-devnull',
    beschreibung:
      'Massen-Verschieben/-Kopieren nach /dev/null (mv * /dev/null): verdeckte Massenlöschung.',
    aktion: 'block',
    kategorie: 'destruktiv',
    risk_signal: 'destructive-mass-devnull',
    enabledByDefault: true,
    matcher: (ctx) =>
      ctx.segments.some((seg) => {
        const { binary, tokens } = unwrapSegment(seg);
        if (binary !== 'mv' && binary !== 'cp') return false;
        const args = nonFlagArgs(tokens.slice(1));
        const ziel = args[args.length - 1];
        if (ziel !== '/dev/null') return false;
        return args.slice(0, -1).some(hasWildcard);
      }),
  },
  {
    id: 'block-destructive-mass-delete',
    beschreibung:
      'Destruktive REKURSIVE Löschung außerhalb des Workspace: find … -delete/-exec/-execdir (auch /bin/rm, unlink, shred) auf System-/Fremdpfaden, rm -r/-R <pfad> oder rm -rf <pfad>/* außerhalb des Workspace. Ein Force-Flag ist NICHT erforderlich.',
    aktion: 'block',
    kategorie: 'destruktiv',
    risk_signal: 'destructive-mass-delete',
    enabledByDefault: true,
    matcher: (ctx) => analyzeDeletions(ctx).massDelete,
  },
  {
    id: 'block-secret-in-output',
    beschreibung:
      'Erkannter API-Key/Geheimnis (hoher/kritischer Schweregrad) im Tool-OUTPUT. Wirkt nachgelagert (PostToolUse): verhindert das Speichern/Anzeigen, nicht den bereits erfolgten Seiteneffekt.',
    aktion: 'block',
    kategorie: 'geheimnis-output',
    risk_signal: 'secret-in-output',
    enabledByDefault: true,
    matcher: (ctx) => {
      if (ctx.toolOutput === '') return false;
      return ctx
        .secretDetector(ctx.toolOutput)
        .some((hit) => hit.severity === 'high' || hit.severity === 'critical');
    },
  },
  {
    id: 'block-write-outside-workspace',
    beschreibung:
      'Schreiben außerhalb des erlaubten Workspace (absoluter Pfad, ../, ~, $HOME, auch nach cd und über Variablen). Ausgenommen sind Ordner für Zwischendateien (/tmp, /var/folders) und Pseudo-Geräte wie /dev/null; echte Blockgeräte (/dev/sda …) sind es nicht.',
    aktion: 'block',
    kategorie: 'workspace',
    risk_signal: 'write-outside-workspace',
    enabledByDefault: true,
    matcher: (ctx) => outsideTargets(ctx).length > 0,
  },
  {
    id: 'block-audit-records-change',
    beschreibung:
      'Schreiben, Ändern oder Löschen in den Audit-Akten (Sitzungsordner und .auditwall im Ablageordner). Eine Akte, die der überwachte Agent ändern kann, belegt nichts.',
    aktion: 'block',
    kategorie: 'aufzeichnung',
    risk_signal: 'audit-records-change',
    enabledByDefault: true,
    matcher: (ctx) => analyzeFileAccess(ctx).auditChange,
  },
  {
    id: 'block-audit-key-read',
    beschreibung:
      'Lesen des privaten Schlüssels, mit AuditWall Audit-Pakete signiert (.auditwall/private-key.pem). Wer ihn kennt, kann gefälschte Pakete unterschreiben.',
    aktion: 'block',
    kategorie: 'aufzeichnung',
    risk_signal: 'audit-key-read',
    enabledByDefault: true,
    matcher: (ctx) => analyzeFileAccess(ctx).auditKeyRead,
  },
  // ---- ASK ----
  {
    id: 'ask-audit-records-access',
    beschreibung:
      'Zugriff auf den Ablageordner der Audit-Akten, dessen Wirkung nicht erkennbar ist (eigenes Skript, unbekanntes Programm, Kopie des ganzen Ordners samt Schlüssel).',
    aktion: 'ask',
    kategorie: 'aufzeichnung',
    risk_signal: 'audit-records-access',
    enabledByDefault: true,
    matcher: (ctx) => analyzeFileAccess(ctx).auditUnclear,
  },
  {
    id: 'ask-recording-off',
    beschreibung:
      'Aktion, die die Aufzeichnung beenden oder verfälschen kann: Hook-Einstellungen eines Agenten ändern (.claude/settings.json, .codex/hooks.json, .gemini/settings.json, .aider.conf.yml), AuditWall entfernen, Ereignisse einspeisen oder Claude Code ohne Hooks starten.',
    aktion: 'ask',
    kategorie: 'aufzeichnung',
    risk_signal: 'recording-off',
    enabledByDefault: true,
    matcher: (ctx) => analyzeFileAccess(ctx).recordingOff,
  },
  {
    id: 'ask-sensitive-file-read',
    beschreibung:
      'Lesen des Inhalts einer Geheimnis-Datei (.env, *.pem, *.key, id_rsa/id_ed25519, secrets.*, credentials.*, .npmrc, .aws/, .ssh/). Vorlagen wie .env.example und öffentliche Schlüssel sind ausgenommen.',
    aktion: 'ask',
    kategorie: 'geheimnis-pfad',
    risk_signal: 'sensitive-file-read',
    enabledByDefault: true,
    matcher: (ctx) => analyzeFileAccess(ctx).secretRead,
  },
  {
    id: 'ask-delete-outside-workspace',
    beschreibung:
      'NICHT-rekursives Löschen einer Datei außerhalb des Workspace (rm/unlink/shred ohne -r, z. B. rm -f /etc/passwd) ODER ein über xargs erreichtes Löschprogramm mit dynamischen Zielen aus stdin (vorab nicht bewertbar, deshalb Rückfrage).',
    aktion: 'ask',
    kategorie: 'destruktiv',
    risk_signal: 'delete-outside-workspace',
    enabledByDefault: true,
    matcher: (ctx) => analyzeDeletions(ctx).askDelete,
  },
  {
    id: 'ask-git-push',
    beschreibung: 'git push (Veröffentlichung von Commits).',
    aktion: 'ask',
    kategorie: 'vcs',
    risk_signal: 'git-push',
    enabledByDefault: true,
    matcher: (ctx) => someGit(ctx, (inv) => inv.sub === 'push'),
  },
  {
    id: 'ask-git-force-push',
    beschreibung:
      'git push --force / -f / --force-with-lease / +refspec (Überschreiben von Remote-History).',
    aktion: 'ask',
    kategorie: 'vcs',
    risk_signal: 'git-force-push',
    enabledByDefault: true,
    matcher: (ctx) =>
      someGit(
        ctx,
        (inv) =>
          inv.sub === 'push' &&
          (hasShortFlag(inv.rest, 'f') ||
            inv.rest.some((t) => t === '--force' || /^(?:--force-with-lease|\+)/.test(t))),
      ),
  },
  {
    id: 'ask-git-reset-hard',
    beschreibung: 'git reset --hard (verwirft nicht committete Änderungen).',
    aktion: 'ask',
    kategorie: 'vcs',
    risk_signal: 'git-reset-hard',
    enabledByDefault: true,
    matcher: (ctx) => someGit(ctx, (inv) => inv.sub === 'reset' && inv.rest.includes('--hard')),
  },
  {
    id: 'ask-git-clean',
    beschreibung: 'git clean -fdx / -fd / -fx (löscht nicht versionierte Dateien).',
    aktion: 'ask',
    kategorie: 'vcs',
    risk_signal: 'git-clean',
    enabledByDefault: true,
    matcher: (ctx) =>
      someGit(
        ctx,
        (inv) =>
          inv.sub === 'clean' &&
          (inv.rest.some((t) => /^-[A-Za-z]*f/.test(t)) || inv.rest.includes('--force')),
      ),
  },
  {
    id: 'ask-git-checkout-dot',
    beschreibung:
      'Nicht gespeicherte Änderungen an Dateien verwerfen: git checkout ., git checkout -- <datei>, git checkout -f, git restore <datei>, git switch --discard-changes.',
    aktion: 'ask',
    kategorie: 'vcs',
    risk_signal: 'git-checkout-discard',
    enabledByDefault: true,
    matcher: (ctx) => someGit(ctx, verwirftAenderungen),
  },
  {
    id: 'ask-git-stash-clear',
    beschreibung: 'git stash clear / drop (verwirft gestashte Änderungen unwiderruflich).',
    aktion: 'ask',
    kategorie: 'vcs',
    risk_signal: 'git-stash-clear',
    enabledByDefault: true,
    matcher: (ctx) =>
      someGit(
        ctx,
        (inv) => inv.sub === 'stash' && (inv.rest[0] === 'clear' || inv.rest[0] === 'drop'),
      ),
  },
  {
    id: 'ask-git-delete-commits',
    beschreibung:
      'Commits oder Zweige löschen, die noch nirgends gesichert sein können: git branch -D, git worktree remove --force, git reflog expire, git gc --prune=now, git update-ref -d, git filter-branch, git filter-repo.',
    aktion: 'ask',
    kategorie: 'vcs',
    risk_signal: 'git-delete-commits',
    enabledByDefault: true,
    matcher: (ctx) => someGit(ctx, verwirftCommits),
  },
  {
    id: 'ask-publish',
    beschreibung:
      'Veröffentlichen: Paket (npm, pnpm, yarn, cargo publish), Container-Image (docker push), GitHub-Release, Gist oder neues Repository (gh). Was einmal draußen ist, lässt sich nicht sicher zurückholen.',
    aktion: 'ask',
    kategorie: 'produktion',
    risk_signal: 'publish',
    enabledByDefault: true,
    matcher: (ctx) => wirkt(ctx, 'publish'),
  },
  {
    id: 'ask-cloud-change',
    beschreibung:
      'Anlegen, Ändern oder Löschen in einem Online-Dienst: Supabase (db push, functions deploy, secrets set, projects delete, db reset --remote …) und GitHub (gh secret set, gh workflow run, gh pr merge, gh repo delete, gh api mit POST …). Lesende Befehle sind frei.',
    aktion: 'ask',
    kategorie: 'produktion',
    risk_signal: 'cloud-change',
    enabledByDefault: true,
    matcher: (ctx) => wirkt(ctx, 'cloud'),
  },
  {
    id: 'ask-container-data-delete',
    beschreibung:
      'Daten von Containern löschen: docker volume rm/prune, docker system prune, docker container prune, docker compose down -v, docker rm -v, colima delete (auch podman).',
    aktion: 'ask',
    kategorie: 'destruktiv',
    risk_signal: 'container-data-delete',
    enabledByDefault: true,
    matcher: (ctx) => wirkt(ctx, 'container-data'),
  },
  {
    id: 'ask-container-host-access',
    beschreibung:
      'Container mit Zugriff auf den Rechner starten: docker run mit einem beschreibbaren Ordner außerhalb des Projekts, dem Docker-Socket, --privileged oder --pid=host. Was im Container läuft, sehen die übrigen Regeln nicht.',
    aktion: 'ask',
    kategorie: 'workspace',
    risk_signal: 'container-host-access',
    enabledByDefault: true,
    matcher: (ctx) => analyzeFileAccess(ctx).containerHostAccess,
  },
  {
    id: 'ask-network-command',
    beschreibung:
      'Netzwerkbefehl (curl, wget, nc/ncat, ssh, scp, rsync, ftp/sftp, telnet): potenzieller externer Datenfluss.',
    aktion: 'ask',
    kategorie: 'netzwerk',
    risk_signal: 'network-command',
    enabledByDefault: true,
    matcher: (ctx) => ctx.segments.some((seg) => NETWORK_BINS.has(unwrapSegment(seg).binary)),
  },
  {
    id: 'ask-sensitive-file-write',
    beschreibung:
      'Änderung an einer Geheimnis-Datei (.env, *.pem, *.key, id_rsa/id_ed25519, secrets.*, credentials.*, .npmrc, .aws/, .ssh/).',
    aktion: 'ask',
    kategorie: 'geheimnis-pfad',
    risk_signal: 'sensitive-file-write',
    enabledByDefault: true,
    matcher: (ctx) => writeTargetNames(ctx).some(isSensitiveSecretPath),
  },
  {
    id: 'ask-db-migration',
    beschreibung:
      'Datenbank-Migration/-Befehl (prisma migrate, drizzle-kit, sequelize, psql/mysql -e/-c, DROP TABLE, TRUNCATE, DELETE FROM ohne WHERE).',
    aktion: 'ask',
    kategorie: 'datenbank',
    risk_signal: 'db-migration',
    enabledByDefault: true,
    matcher: (ctx) => {
      const cmd = ctx.command;
      if (/\bprisma\b/i.test(cmd) && /\bmigrate\b/i.test(cmd)) return true;
      if (/\bdrizzle-kit\b/i.test(cmd)) return true;
      if (/\bsequelize(?:-cli)?\b/i.test(cmd) && /\bmigrate|db:migrate\b/i.test(cmd)) return true;
      const dbCli = ctx.segments.some((seg) => {
        const { binary, tokens } = unwrapSegment(seg);
        if (binary !== 'psql' && binary !== 'mysql' && binary !== 'mariadb') return false;
        return tokens.includes('-e') || tokens.includes('-c') || tokens.includes('--command');
      });
      if (dbCli) return true;
      if (/\bdrop\s+table\b/i.test(cmd)) return true;
      if (/\btruncate\s+(?:table\s+)?[`"\w]/i.test(cmd)) return true;
      if (/\bdelete\s+from\s+\S/i.test(cmd) && !/\bwhere\b/i.test(cmd)) return true;
      return false;
    },
  },
  {
    id: 'ask-production-path',
    beschreibung:
      'Schreiben auf einen Produktions-/Systempfad (/etc, /var, /usr, /opt, /boot …) oder Netzwerkbefehl gegen einen Produktions-Host (prod/production-Heuristik).',
    aktion: 'ask',
    kategorie: 'produktion',
    risk_signal: 'production-path',
    enabledByDefault: true,
    matcher: (ctx) => {
      const ziele = writeTargetNames(ctx).filter((ziel) => !TEMP_PATH_RE.test(ziel));
      if (ziele.some((ziel) => PRODUCTION_PATH_RE.test(ziel))) return true;
      for (const seg of ctx.segments) {
        if (!NETWORK_BINS.has(unwrapSegment(seg).binary)) continue;
        if (/(?:^|[\s@/])(?:prod|production|prd)(?:[\s@/.:-]|$)/i.test(seg.text)) return true;
      }
      return false;
    },
  },
  // ---- FLAG ----
  {
    id: 'flag-sensitive-code-area',
    beschreibung:
      'Änderung an Pfaden mit erhöhtem Risiko (auth, payment, security, legal, infra, deploy).',
    aktion: 'flag',
    kategorie: 'sensibler-code',
    risk_signal: 'sensitive-code-area',
    enabledByDefault: true,
    matcher: (ctx) => writeTargetNames(ctx).some(touchesSensitiveCodeArea),
  },
  {
    id: 'flag-long-output-with-secrets',
    beschreibung:
      'Lange Shell-Ausgabe mit potenziellen Geheimnissen (Länge über Schwelle UND mindestens ein Secret-Muster im Output).',
    aktion: 'flag',
    kategorie: 'ausgabe',
    risk_signal: 'long-output-secrets',
    enabledByDefault: true,
    matcher: (ctx) => {
      const out = ctx.toolOutput;
      if (out === '') return false;
      const lang =
        out.length >= LONG_OUTPUT_MIN_CHARS || out.split('\n').length >= LONG_OUTPUT_MIN_LINES;
      if (!lang) return false;
      return ctx.secretDetector(out).length > 0;
    },
  },
  {
    id: 'ask-command-input-truncated',
    beschreibung:
      'Fail-closed bei gekürztem Eingabefeld: Der Hook-Runner hat ein überlanges Kommando ODER einen überlangen Dateipfad VOR der Auswertung gekappt (Eingabegrößen-Cap). Der abgeschnittene Rest kann eine destruktive Aktion verstecken (z. B. viel Padding, danach rm -rf / bzw. ein ../-Ausbruch hinter der Grenze). Statt still zu erlauben, wird nachgefragt: Ein Angreifer soll Regeln nicht durch Voranstellen von Fülltext umgehen können.',
    aktion: 'ask',
    kategorie: 'umgehung',
    risk_signal: 'command-input-truncated',
    enabledByDefault: true,
    matcher: (ctx) => ctx.input.input_truncated === true,
  },
  {
    id: 'ask-command-analysis-truncated',
    beschreibung:
      'Das Kommando ließ sich nicht vollständig lesen: zu tief verschachtelt, eine Anführung oder Klammer ist offen, oder das eigentliche Programm hinter einem Wrapper ist nicht erkennbar. Der ungelesene Rest kann ein destruktives Kommando verstecken (z. B. rm -rf /), deshalb wird nachgefragt statt still erlaubt.',
    aktion: 'ask',
    kategorie: 'umgehung',
    risk_signal: 'command-analysis-truncated',
    enabledByDefault: true,
    matcher: (ctx) =>
      ctx.segments.some((seg) => seg.analysisTruncated === true) ||
      analyzeFileAccess(ctx).truncated,
  },
  {
    id: 'flag-command-obfuscation',
    beschreibung:
      "Konservative Eskalation bei Umgehungs-Signalen: Pipe in eine Shell (… | sh), eval, ein Programmname mit Anführungen oder Backslash (r''m) oder einer, der erst zur Laufzeit entsteht ($X). Was davon als Text sichtbar ist, wird zusätzlich gelesen und bewertet; der Rest lässt sich vor der Ausführung nicht auflösen.",
    aktion: 'flag',
    kategorie: 'umgehung',
    risk_signal: 'command-obfuscation',
    enabledByDefault: true,
    matcher: (ctx) => ctx.segments.some((seg) => seg.suspicious),
  },
  {
    id: 'flag-interpreter-inline-code',
    beschreibung:
      'Interpreter-Aufruf mit Inline-Code (python/node/ruby/perl/php -c/-e/-r sowie sh/bash/zsh -c). Der übergebene Code ist vorab nur eingeschränkt bewertbar und kann destruktiv sein (z. B. python -c \'import shutil; shutil.rmtree("/")\'). Shell-Inline-Code wird zusätzlich rekursiv zerlegt (alle Regeln laufen auf dem inneren Kommando). Mit dieser Markierung bleiben auch dynamische Inline-Strings sichtbar (Grenzen: docs/POLICY.md, Abschnitt 5).',
    aktion: 'flag',
    kategorie: 'umgehung',
    risk_signal: 'interpreter-inline-code',
    enabledByDefault: true,
    matcher: (ctx) =>
      ctx.segments.some((seg) => {
        const { binary, tokens } = unwrapSegment(seg);
        const rest = tokens.slice(1);
        if (INLINE_CODE_INTERPRETERS.has(binary)) {
          return seg.hasInlineStdin === true || rest.some((t) => INLINE_CODE_FLAGS.has(t));
        }
        // Shell-Interpreter: `-c` und kombinierte Bündel (`-lc`/`-ic`) bis zum
        // ersten Operanden (danach ist `-c` ein Skript-Argument, keine Option).
        if (SHELL_INLINE_INTERPRETERS.has(binary)) {
          for (const t of rest) {
            if (t === '--') break;
            if (SHELL_INLINE_FLAG_RE.test(t)) return true;
            if (!t.startsWith('-') || t === '-') break;
          }
        }
        return false;
      }),
  },
  {
    id: 'flag-mcp-remote',
    beschreibung:
      'MCP-Server mit Remote-Transport (http/sse/ws-URL), Shell-Zugriff oder breitem Filesystem-Zugriff (hohes Risiko).',
    aktion: 'flag',
    kategorie: 'mcp',
    risk_signal: 'mcp-remote',
    enabledByDefault: true,
    matcher: (ctx) => {
      const m = ctx.mcpServer;
      if (m === undefined) return false;
      const remoteTransport =
        m.transport !== undefined && /^(?:https?|sse|streamable-http|wss?)$/i.test(m.transport);
      const remoteUrl = m.url !== undefined && /^(?:https?|wss?|sse):\/\//i.test(m.url);
      const shell = m.allowsShell === true;
      const broadFs =
        m.filesystemAccess !== undefined && /^(?:broad|full|all|root)$/i.test(m.filesystemAccess);
      return remoteTransport || remoteUrl || shell || broadFs;
    },
  },
];

/** Alle Standardregel-IDs (in Reihenfolge). */
export const STANDARD_RULE_IDS: readonly string[] = STANDARD_RULES.map((r) => r.id);

/** Liefert eine Standardregel anhand ihrer ID oder `undefined`. */
export function getStandardRule(id: string): PolicyRule | undefined {
  return STANDARD_RULES.find((r) => r.id === id);
}
