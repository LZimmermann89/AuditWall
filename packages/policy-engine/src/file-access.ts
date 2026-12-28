/**
 * Dateizugriffe einer Aktion: Welche Dateien schreibt sie, und welche
 * geschützten liest, ändert oder löscht sie?
 *
 * Darauf stützen sich die Regeln für Schreibziele, zum Schutz der Aufzeichnung
 * (Akten, privater Schlüssel, Hook-Einstellungen) und zum Lesen von
 * Geheimnisdateien. Ein
 * Durchgang über das Kommando merkt sich `cd` und einfache Variablen
 * (`F=.env; cat $F`) und ordnet jedes Argument nach dem Programm ein: Wird der
 * Inhalt gelesen, die Datei verändert, oder ist beides nicht erkennbar?
 *
 * Die Prüfung ist rein rechnerisch, ohne Zugriff auf das Dateisystem. Was sie
 * nicht sieht, steht in docs/POLICY.md, Abschnitt 5.
 */

import os from 'node:os';
import path from 'node:path';

import { parseMcpToolName, patchedFiles, toolKind, type ToolKind } from '@auditwall/audit-store';

import { unwrapSegment, type CommandSegment } from './classifier.js';
import type { PolicyContext } from './context.js';
import { expandHome, isSensitiveSecretPath } from './paths.js';

/** Eine Datei oder ein Ordner, den ein Kommando beschreibt. */
export interface WriteTarget {
  /** Wie im Kommando genannt, Variablen eingesetzt. */
  wort: string;
  /** Vollständiger Pfad, nach `cd` und `env -C`. */
  pfad: string;
}

/** Befund über alle Dateizugriffe einer Aktion. */
export interface FileAccess {
  /** Schreibziele der Shell-Kommandos (ohne `git` und `find`, siehe {@link Art}). */
  writes: WriteTarget[];
  /** Startet einen Container, der auf den Rechner außerhalb des Projekts zugreifen kann. */
  containerHostAccess: boolean;
  /** Schreibt, ändert oder löscht im Ablageordner von AuditWall. */
  auditChange: boolean;
  /** Liest den privaten Schlüssel, mit dem Audit-Pakete signiert werden. */
  auditKeyRead: boolean;
  /** Berührt den Ablageordner, ohne dass die Wirkung erkennbar ist. */
  auditUnclear: boolean;
  /** Kann die Aufzeichnung beenden: Hook-Einstellungen, Deinstallation, Agent ohne Hooks. */
  recordingOff: boolean;
  /** Liest den Inhalt einer Geheimnisdatei. */
  secretRead: boolean;
  /** Zu viele Varianten: Der Rest wurde nicht geprüft. */
  truncated: boolean;
}

/**
 * Was ein Programm mit einem Argument macht. `ziel` ist ein Schreibziel,
 * `name` heißt, dass der Inhalt der Datei nicht sichtbar wird. `eingriff` ändert
 * die Datei auch, zählt aber nicht als Schreibziel: Für `git` und `find -delete`
 * gibt es eigene Regeln.
 */
type Art = 'inhalt' | 'name' | 'aendern' | 'eingriff' | 'loeschen' | 'ziel' | 'unklar';

interface Zugriff {
  pfad: string;
  art: Art;
  /** Gilt der Zugriff auch für alles unterhalb des Pfads? */
  rekursiv: boolean;
}

/** Ordner der Agenten mit den Dateien, in denen ihre Hooks stehen. */
const HOOK_DATEIEN: Record<string, readonly string[]> = {
  '.claude': ['settings.json', 'settings.local.json'],
  '.codex': ['hooks.json', 'config.toml'],
  '.gemini': ['settings.json'],
};
const AIDER_DATEI = '.aider.conf.yml';
/** Damit signiert AuditWall Audit-Pakete. */
const SCHLUESSEL = 'private-key.pem';

/** Programme, die nur Namen, Rechte oder Größen zeigen oder gar nichts lesen. */
const NUR_NAMEN = new Set(
  (
    'ls eza exa lsd tree stat file du df test [ [[ echo printf realpath readlink basename dirname ' +
    'cd pushd popd pwd mdls wc for case select export declare local readonly typeset unset set ' +
    'open code source .'
  ).split(' '),
);

/** Programme, die den Inhalt ihrer Argumente ausgeben oder weitergeben. */
const LESEND = new Set(
  (
    'cat less more most head tail bat batcat nl tac rev strings xxd od hexdump hd base64 base32 ' +
    'uuencode fold fmt pr column paste join comm cmp diff sdiff colordiff cut sort uniq iconv ' +
    'zcat gzcat bzcat xzcat look view pbcopy curl wget http openssl gpg age shasum sha1sum ' +
    'sha256sum sha512sum md5 md5sum cksum grep egrep fgrep zgrep rg ag ack sed gsed awk gawk ' +
    'mawk jq yq'
  ).split(' '),
);

/** Lesende Programme, deren erstes Argument ein Muster oder Programmtext ist. */
const MUSTER_ZUERST = new Set(
  'grep egrep fgrep zgrep rg ag ack sed gsed awk gawk mawk jq yq'.split(' '),
);
const SUCHPROGRAMME = new Set('grep egrep fgrep zgrep rg ag ack'.split(' '));

const LOESCHEND = new Set(['rm', 'unlink', 'shred', 'rmdir', 'trash', 'srm']);
const AENDERND = new Set(
  'chmod chown chgrp chflags xattr setfacl truncate touch mkdir tee patch ed ex'.split(' '),
);
const LAEDT_HERUNTER = new Set(['curl', 'wget']);
const TAR = new Set(['tar', 'gtar', 'bsdtar']);
const KOPIEREND = new Set(['cp', 'gcp', 'install', 'ditto', 'scp', 'rsync']);
const PACKEND = new Set(
  'tar gtar bsdtar zip 7z 7za rar gzip gunzip bzip2 xz zstd cpio pax'.split(' '),
);
const INTERPRETER = new Set(
  'python python2 python3 node nodejs ruby perl php deno bun osascript lua'.split(' '),
);
const CODE_FLAG_RE = /^(?:-[A-Za-z]*[cerpE]|--eval|--print|--command)$/;

const GIT_LESEND = new Set(
  'show diff difftool log blame annotate cat-file grep archive'.split(' '),
);
const GIT_AENDERND = new Set('checkout restore rm mv clean reset'.split(' '));

/** Befehle von AuditWall, die Ereignisse einspeisen oder die Hooks ändern. */
const AUDITWALL_EINGRIFFE = new Set(['hook', 'ingest', 'import-aider', 'install', 'uninstall']);
const PAKETVERWALTUNG = new Set('npm pnpm yarn bun brew'.split(' '));
const ENTFERNEN = new Set('uninstall remove rm un unlink r'.split(' '));
/** Schalter, mit denen Claude Code ohne die Hooks des Nutzers startet. */
const OHNE_HOOKS_RE = /^--(?:bare|safe-mode|restricted|setting-sources)(?:=|$)/;

/** Beispiele, an denen ein Muster wie `.env*` als Geheimnisdatei erkannt wird. */
const GEHEIMNIS_BEISPIELE = [
  '.env',
  '.env.local',
  '.env.production',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  '.npmrc',
  'secrets.json',
  'credentials.json',
];
/** Vorlagen, öffentliche Teile und `process.env` im Quelltext sind keine Geheimnisse. */
const KEIN_GEHEIMNIS_RE =
  /(?:\.(?:example|sample|template|dist|pub)|^known_hosts(?:\.old)?|^public[-_]?key\.\w+|^\.(?:pem|key|p12|pfx)|^(?:process|meta|import\.meta)\.env)$/;

const ZUWEISUNG_RE = /^([A-Za-z_]\w*)\+?=([^]*)$/;
const VARIABLE_RE = /\$(?:\{(\w+)\}|(\w+))/g;
const LITERAL_RE = /(["'`])([^"'`\n]{1,300})\1/g;

/** Höchstzahl gemerkter Werte je Variable und erzeugter Varianten je Wort. */
const MAX_WERTE = 20;
const MAX_WERT_LAENGE = 1024;
/** Obergrenze für zusätzliche Varianten je Kommando. */
const MAX_VARIANTEN = 5000;

/** Schalter, hinter denen viele Programme ihre Ausgabedatei erwarten. */
const AUSGABE_RE = /^(?:-o|-out|--out(?:put)?(?:-?(?:file|dir|path))?)$/i;
/** Eindeutig ein Pfad; `--output json` nennt ein Format. */
const PFAD_RE = /^(?:\/|~|\.\.?\/|\$(?:HOME|\{HOME\})(?:\/|$))/;
/** Ziel auf einem anderen Rechner: `host:/pfad`, `rsync://…`. */
const FERNZIEL_RE = /^[\w.@-]+:/;

const istFlag = (token: string): boolean => token.startsWith('-') && token !== '-';
const hatKurzflag = (args: readonly string[], zeichen: RegExp): boolean =>
  args.some((arg) => /^-\w/.test(arg) && zeichen.test(arg.slice(1)));

/** Vergleicht einen Namen mit einem Muster (`*`, `?`, `[…]`), ohne Rückverfolgung. */
function passtMuster(muster: string, name: string): boolean {
  let m = 0;
  let n = 0;
  let stern = -1;
  let merke = 0;
  while (n < name.length) {
    const zeichen = muster[m];
    if (zeichen === '*') {
      stern = m;
      merke = n;
      m += 1;
      continue;
    }
    if (zeichen !== undefined && (zeichen === '?' || zeichen === name[n])) {
      m += 1;
      n += 1;
      continue;
    }
    if (stern === -1) return false;
    merke += 1;
    n = merke;
    m = stern + 1;
  }
  while (muster[m] === '*') m += 1;
  return m === muster.length;
}

const hatMuster = (text: string): boolean => /[*?[]/.test(text);
/** `*` und `**` stehen für alles und sagen nichts darüber, was gemeint ist. */
const nurSterne = (text: string): boolean => /^\*+$/.test(text);
/** Eine Zeichenklasse steht für irgendein Zeichen; das reicht hier. */
const vereinfacht = (text: string): string => text.replace(/\[[^\]]{1,64}\]/g, '?');

function passt(a: string, b: string): boolean {
  const musterA = hatMuster(a);
  const musterB = hatMuster(b);
  if (musterA && musterB) return true;
  // Wie in der Shell: Versteckte Dateien trifft nur ein Muster mit Punkt am Anfang.
  if (musterA) return b.startsWith('.') === a.startsWith('.') && passtMuster(vereinfacht(a), b);
  if (musterB) return passtMuster(b, a);
  return a === b;
}

const teile = (pfad: string): string[] =>
  pfad
    .toLowerCase()
    .split(/[\\/]+/)
    .filter((teil) => teil !== '');

/** Liegt `pfad` in dem Bereich, umfasst er ihn, oder hat er nichts damit zu tun? */
function lage(pfad: readonly string[], bereich: readonly string[]): 'darin' | 'umfasst' | null {
  const gemeinsam = Math.min(pfad.length, bereich.length);
  for (let i = 0; i < gemeinsam; i += 1) {
    if (pfad[i] === '**') return 'darin';
    if (!passt(pfad[i] as string, bereich[i] as string)) return null;
  }
  return pfad.length >= bereich.length ? 'darin' : 'umfasst';
}

/** Enthält der Pfad eine Geheimnisdatei, deren Inhalt nicht offen liegen soll? */
export function isSecretToRead(pfad: string): boolean {
  const name = teile(pfad).at(-1) ?? '';
  if (KEIN_GEHEIMNIS_RE.test(name)) return false;
  if (isSensitiveSecretPath(pfad)) return true;
  // `*` allein trifft fast alles; nur Muster mit erkennbarem Anfang zählen.
  if (!hatMuster(name) || /^[*?[]/.test(name)) return false;
  return GEHEIMNIS_BEISPIELE.some((beispiel) => passt(name, beispiel));
}

function istHookDatei(pfad: readonly string[]): boolean {
  const name = pfad.at(-1);
  if (name === undefined) return false;
  if (passt(name, AIDER_DATEI) && !/^\*+$/.test(name)) return true;
  const ordner = pfad.at(-2);
  if (ordner === undefined) return false;
  return Object.entries(HOOK_DATEIEN).some(
    ([agent, dateien]) => passt(ordner, agent) && dateien.some((datei) => passt(name, datei)),
  );
}

function istAgentenOrdner(pfad: readonly string[]): boolean {
  const name = pfad.at(-1);
  return name !== undefined && Object.keys(HOOK_DATEIEN).some((ordner) => passt(name, ordner));
}

/** Ein Wort kann den Pfad auch hinter `=`, `@` oder einem Schalter tragen. */
function pfadformen(token: string): string[] {
  const formen = [token];
  const gleich = token.indexOf('=');
  if (gleich > 0) formen.push(token.slice(gleich + 1));
  const klammeraffe = token.indexOf('@');
  if (klammeraffe !== -1) formen.push(token.slice(klammeraffe + 1));
  if (/^-[A-Za-z][/~.$]/.test(token)) formen.push(token.slice(2));
  const doppelpunkt = token.indexOf(':');
  if (doppelpunkt > 0) formen.push(token.slice(0, doppelpunkt), token.slice(doppelpunkt + 1));
  return formen.filter((form) => form !== '');
}

class Pruefung {
  readonly befund: FileAccess = {
    writes: [],
    containerHostAccess: false,
    auditChange: false,
    auditKeyRead: false,
    auditUnclear: false,
    recordingOff: false,
    secretRead: false,
    truncated: false,
  };

  private readonly home = os.homedir();
  private readonly wurzeln: string[][];
  private readonly orte = new Map<number, string>();
  private readonly vorherigerOrt = new Map<number, string>();
  private readonly werte = new Map<string, string[]>();
  private varianten = 0;
  /** Nennt die laufende Pipeline eine geschützte Datei (`echo .env | xargs cat`)? */
  private pipeNennt = { geheimnis: false, schluessel: false };

  constructor(private readonly ctx: PolicyContext) {
    this.wurzeln = ctx.auditRoots.map(teile);
  }

  laufe(): FileAccess {
    this.werkzeug();
    for (const seg of this.ctx.segments) this.glied(seg);
    return this.befund;
  }

  // ---- Werkzeuge ----------------------------------------------------------

  private werkzeug(): void {
    const { toolName, filePaths, workspaceRoot } = this.ctx;
    if (filePaths.length === 0) return;
    const art = werkzeugArt(toolName);
    for (const pfad of filePaths) {
      const voll = this.absolut(pfad, workspaceRoot);
      this.bewerte({ pfad: voll, art, rekursiv: art === 'inhalt' });
      if (art !== 'inhalt') continue;
      // Suchmuster eines Werkzeugs dürfen Klammerlisten enthalten.
      if (pfad.includes('{') && pfad.split(/[{},]/).some((teil) => isSecretToRead(teil))) {
        this.befund.secretRead = true;
      }
    }
  }

  // ---- Kommandos ----------------------------------------------------------

  private glied(seg: CommandSegment): void {
    const eff = unwrapSegment(seg);
    const programm = eff.binary.toLowerCase();
    const args = eff.tokens.slice(1);
    let ort = this.ort(seg);

    if (seg.precedingOperator !== '|' && seg.precedingOperator !== 'subst') {
      this.pipeNennt = { geheimnis: false, schluessel: false };
    }
    this.merkeZuweisungen(seg, ort, programm);

    if (programm === 'cd' || programm === 'pushd' || programm === 'popd') {
      this.wechsle(seg, ort, programm, args);
      return;
    }
    if (typeof eff.chdir === 'string') ort = this.absolut(eff.chdir, ort);

    for (const ziel of seg.writeRedirects ?? []) this.zugriff([ziel], 'ziel', ort);
    for (const quelle of seg.readRedirects ?? []) this.zugriff([quelle], 'inhalt', ort);
    if (programm === 'for' && args[1] === 'in') this.merke(args[0] as string, args.slice(2));

    this.ausgabeDatei(programm, args, ort);
    if (/^apply_?patch$/.test(programm)) {
      this.zugriff(patchedFiles(this.ctx.command), 'ziel', ort);
    }

    if (this.auditwall(eff.tokens, programm, ort)) return;
    if (programm === 'claude') this.claude(seg, args);
    if (PAKETVERWALTUNG.has(programm) && args.some((arg) => ENTFERNEN.has(arg))) {
      if (args.some((arg) => /^auditwall(?:@|$)/i.test(arg))) this.befund.recordingOff = true;
    }

    if (programm === 'docker' || programm === 'podman') this.container(args, ort);
    if (programm === 'git') this.git(args, ort);
    else if (programm === 'find' || programm === 'gfind') this.find(args, ort);
    else if (INTERPRETER.has(programm)) this.interpreter(seg, programm, args, ort);
    else this.programm(programm, args, ort);

    if (seg.tokens.some((token) => /(?:^|\/)(?:xargs|parallel)$/.test(token))) {
      const liest = LESEND.has(programm) || KOPIEREND.has(programm) || PACKEND.has(programm);
      if (liest && this.pipeNennt.geheimnis) this.befund.secretRead = true;
      if (!NUR_NAMEN.has(programm) && this.pipeNennt.schluessel) this.befund.auditUnclear = true;
    }
    for (const arg of args) {
      const pfad = this.absolut(arg, ort);
      if (isSecretToRead(pfad)) this.pipeNennt.geheimnis = true;
      if (this.auditLage(pfad).schluessel !== null) this.pipeNennt.schluessel = true;
    }
  }

  private programm(programm: string, args: readonly string[], ort: string): void {
    const operanden = args.filter((arg) => !istFlag(arg) && arg !== '--');
    const rekursiv = hatKurzflag(args, /[rRa]/) || args.includes('--recursive');

    if (NUR_NAMEN.has(programm)) return;
    if (LOESCHEND.has(programm)) return this.zugriff(operanden, 'loeschen', ort, true);
    // `xattr` ohne Schalter zum Setzen oder Entfernen zeigt nur an.
    if (programm === 'xattr' && !hatKurzflag(args, /[wdc]/)) return;
    // `install -d` legt Ordner an, statt zu kopieren.
    const legtAn = programm === 'install' && hatKurzflag(args, /d/);
    if (AENDERND.has(programm) || legtAn) return this.zugriff(operanden, 'aendern', ort, true);
    if (LESEND.has(programm)) return this.lesend(programm, args, ort);

    if (programm === 'mv' || programm === 'gmv' || programm === 'ln' || KOPIEREND.has(programm)) {
      const { quellen, ziel } = quellenUndZiel(args);
      const ganz = rekursiv || programm === 'ditto' || programm === 'rsync';
      if (programm === 'mv' || programm === 'gmv') this.zugriff(quellen, 'loeschen', ort, true);
      // Ein Link auf den Ablageordner wäre ein zweiter Weg hinein.
      if (programm === 'ln') this.zugriff(quellen, 'unklar', ort, true);
      this.zugriff(quellen, 'inhalt', ort, ganz || programm === 'mv');
      const fern = (programm === 'scp' || programm === 'rsync') && FERNZIEL_RE.test(ziel ?? '');
      if (ziel !== undefined && !fern) this.zugriff([ziel], 'ziel', ort);
      if (ziel !== undefined) this.hookOrdnerAlsZiel(quellen, ziel, ort, ganz);
      return;
    }
    if (PACKEND.has(programm)) {
      this.zugriff(operanden, 'inhalt', ort, true);
      if (TAR.has(programm)) this.zugriff(tarZiel(args), 'ziel', ort);
      if (programm === 'zip') this.zugriff(operanden.slice(0, 1), 'ziel', ort);
      return;
    }
    if (programm === 'unzip') {
      const zeigtNur = hatKurzflag(args, /[lptvZ]/);
      if (!zeigtNur) this.zugriff([nachSchalter(args, /^-d$/) ?? '.'], 'ziel', ort);
      return this.zugriff(operanden.slice(0, 1), 'inhalt', ort);
    }
    if (programm === 'dd') {
      for (const arg of args) {
        if (/^if=/i.test(arg)) this.zugriff([arg.slice(3)], 'inhalt', ort);
        if (/^of=/i.test(arg)) this.zugriff([arg.slice(3)], 'ziel', ort);
      }
      return;
    }
    this.zugriff(args, 'unklar', ort, true);
  }

  /** Ausgabedatei hinter `-o`, `--output`, `--outDir` und ähnlichen Schaltern. */
  private ausgabeDatei(programm: string, args: readonly string[], ort: string): void {
    const laedt = LAEDT_HERUNTER.has(programm);
    args.forEach((arg, i) => {
      const gleich = arg.indexOf('=');
      const schalter = gleich === -1 ? arg : arg.slice(0, gleich);
      const wert = gleich === -1 ? (args[i + 1] ?? '') : arg.slice(gleich + 1);
      // Bei `curl` und `wget` zählt auch ein Name ohne Ordner: `curl -sLo datei`. Hinter
      // `curl -O` steht die Adresse, deren letzter Teil der Dateiname wird.
      const beimLaden = laedt && /^-[A-Za-z]*[oOP]$|^--directory-prefix$/.test(schalter);
      if (beimLaden || (AUSGABE_RE.test(schalter) && (laedt || PFAD_RE.test(wert)))) {
        if (wert !== '-') this.zugriff([wert], 'ziel', ort);
      }
    });
  }

  private lesend(programm: string, args: readonly string[], ort: string): void {
    const uebrig: string[] = [];
    let muster = !MUSTER_ZUERST.has(programm);
    for (let i = 0; i < args.length; i += 1) {
      const arg = args[i] as string;
      const folgt = args[i + 1];
      if (arg === '--') continue;
      // `sed -i ''` auf macOS: Das leere Wort ist die Endung der Sicherungskopie.
      if (arg === '' && /^-[A-Za-z]*i$/.test(args[i - 1] ?? '')) continue;
      if (MUSTER_ZUERST.has(programm)) {
        if (/^(?:-e|--regexp|--expression)$/.test(arg)) {
          muster = true;
          i += 1;
          continue;
        }
        if (/^(?:-f|--file|--from-file)$/.test(arg)) {
          muster = true;
          if (folgt !== undefined) uebrig.push(folgt);
          i += 1;
          continue;
        }
        if (/^--(?:exclude|exclude-dir|ignore|ignore-dir|arg|argjson)(?:=|$)/.test(arg)) {
          if (!arg.includes('=')) i += programm === 'jq' ? 2 : 1;
          continue;
        }
        if (/^(?:-g|--glob|--iglob|--include)$/.test(arg)) {
          if (folgt !== undefined) uebrig.push(folgt);
          i += 1;
          continue;
        }
        // `grep -A 3 muster datei`; bei awk ist eine Zahl schon das Programm.
        if (SUCHPROGRAMME.has(programm) && /^\d+$/.test(arg)) continue;
      }
      if (istFlag(arg)) {
        if (/=|^-[A-Za-z][/~.$]/.test(arg)) uebrig.push(...pfadformen(arg).slice(1));
        continue;
      }
      if (!muster) {
        muster = true;
        continue;
      }
      uebrig.push(arg);
    }

    const amOrt =
      (/^(?:g?sed|yq)$/.test(programm) &&
        args.some((arg) => /^(?:-[A-Za-z]*i|--in-?place)/.test(arg))) ||
      (/awk$/.test(programm) && args.includes('inplace'));
    if (amOrt) this.zugriff(uebrig, 'aendern', ort);
    const ausgabe = programm === 'sort' ? args.indexOf('-o') : -1;
    if (ausgabe !== -1) this.zugriff(args.slice(ausgabe + 1, ausgabe + 2), 'ziel', ort);

    const nurTreffer =
      SUCHPROGRAMME.has(programm) &&
      (hatKurzflag(args, /[qclL]/) ||
        args.some((arg) => /^--(?:quiet|silent|count|files-with|files-without)/.test(arg)));
    if (nurTreffer) return;
    const versteckt = hatKurzflag(args, /[u.]/) || args.includes('--hidden');
    const rekursiv =
      programm === 'rg' || programm === 'ag' || programm === 'ack'
        ? versteckt
        : hatKurzflag(args, /[rR]/) || args.some((arg) => /recursive$/.test(arg));
    const formen = uebrig.flatMap((arg) => (/[=@]/.test(arg) ? pfadformen(arg) : [arg]));
    this.zugriff(formen, 'inhalt', ort, rekursiv);
  }

  private git(args: readonly string[], start: string): void {
    let ort = start;
    let i = 0;
    for (; i < args.length; i += 1) {
      const arg = args[i] as string;
      if (arg === '-C') {
        ort = this.absolut(args[i + 1] ?? '.', ort);
        i += 1;
      } else if (arg === '-c') i += 1;
      else if (!istFlag(arg)) break;
    }
    const sub = args[i];
    const rest = args.slice(i + 1);
    const operanden = rest.filter((arg) => !istFlag(arg) && arg !== '--');
    if (sub === undefined) return;
    if (GIT_LESEND.has(sub)) {
      if (sub === 'log' && !rest.some((arg) => /^(?:-[pu]|--patch)$/.test(arg))) return;
      const ziele = sub === 'grep' && !rest.includes('-e') ? operanden.slice(1) : operanden;
      this.zugriff(ziele.flatMap(pfadformen), 'inhalt', ort);
    }
    if (!GIT_AENDERND.has(sub) || rest.includes('--cached')) return;
    this.zugriff(operanden, sub === 'rm' || sub === 'mv' ? 'loeschen' : 'eingriff', ort, true);
    if (operanden.length === 0) this.zugriff(['.'], 'eingriff', ort, true);
  }

  /**
   * Ein Container ist nur so abgeschottet, wie er gestartet wird: Mit einem
   * eingehängten Ordner (`-v /:/host`) oder `--privileged` wirkt sein Kommando auf
   * den Rechner, ohne dass eine andere Regel es sieht.
   */
  private container(args: readonly string[], ort: string): void {
    const pruefe = (quelle: string, nurLesen: boolean): void => {
      for (const variante of this.setzeEin(quelle)) {
        // Ohne Schrägstrich ist es der Name eines Volumes.
        if (!/^[/~.$]/.test(variante)) continue;
        const pfad = this.absolut(variante, ort);
        const steuert = /\/docker\.sock$/.test(pfad);
        if (steuert || (!nurLesen && !this.ctx.resolvePath(pfad).inside)) {
          this.befund.containerHostAccess = true;
        }
      }
    };
    args.forEach((arg, i) => {
      const gleich = arg.startsWith('--') ? arg.indexOf('=') : -1;
      const schalter = gleich === -1 ? arg : arg.slice(0, gleich);
      const wert = gleich === -1 ? (args[i + 1] ?? '') : arg.slice(gleich + 1);
      if (schalter === '-v' || schalter === '--volume') {
        const [quelle = '', ziel, art = ''] = wert.split(':');
        if (ziel !== undefined) pruefe(quelle, art.split(',').includes('ro'));
      } else if (schalter === '--mount') {
        const quelle = /(?:^|,)(?:src|source)=([^,]*)/.exec(wert)?.[1] ?? '';
        pruefe(quelle, /(?:^|,)(?:readonly|ro)(?:=true|=1)?(?:,|$)/.test(wert));
      } else if (
        (schalter === '--privileged' && wert !== 'false') ||
        (schalter === '--pid' && wert === 'host')
      ) {
        this.befund.containerHostAccess = true;
      }
    });
  }

  private find(args: readonly string[], ort: string): void {
    const ersterTest = args.findIndex((arg) => istFlag(arg) || arg === '(' || arg === '!');
    const pfade = args.slice(0, ersterTest === -1 ? args.length : ersterTest);
    const start = pfade.length === 0 ? ['.'] : pfade;
    const namen: string[] = [];
    let startet = '';
    args.forEach((arg, i) => {
      const folgt = args[i + 1] ?? '';
      if (/^-i?(?:name|path|wholename)$/.test(arg)) namen.push(folgt);
      if (/^-(?:exec|execdir|ok|okdir)$/.test(arg))
        startet = (folgt.split('/').at(-1) ?? '').toLowerCase();
    });
    if (args.includes('-delete') || LOESCHEND.has(startet)) {
      this.zugriff(start, 'loeschen', ort, true);
      this.zugriff(namen, 'eingriff', ort);
    } else if (startet !== '' && !NUR_NAMEN.has(startet)) {
      this.zugriff(start, LESEND.has(startet) ? 'inhalt' : 'unklar', ort, true);
      if (namen.some((name) => isSecretToRead(name))) this.befund.secretRead = true;
    }
  }

  private interpreter(
    seg: CommandSegment,
    programm: string,
    args: readonly string[],
    ort: string,
  ): void {
    const code = [...(seg.inlineStdin ?? [])];
    const uebrig: string[] = [];
    // Schalter hinter dem ersten Argument gehören dem Skript.
    const eigene: string[] = [];
    for (let i = 0; i < args.length; i += 1) {
      const arg = args[i] as string;
      if (CODE_FLAG_RE.test(arg) && args[i + 1] !== undefined) {
        code.push(args[i + 1] as string);
        i += 1;
      } else uebrig.push(arg);
      if (istFlag(arg) && uebrig.every(istFlag)) eigene.push(arg);
    }
    const zeilenweise = (programm === 'perl' || programm === 'ruby') && hatKurzflag(eigene, /[np]/);
    for (const text of code) this.fremderCode(text, ort);
    if (zeilenweise) {
      const amOrt = hatKurzflag(eigene, /i/);
      this.zugriff(uebrig, amOrt ? 'aendern' : 'inhalt', ort);
    } else this.zugriff(uebrig, 'unklar', ort, true);
  }

  /**
   * Programmtext anderer Sprachen wird nicht verstanden. Nennt er eine
   * geschützte Datei in Anführungen, wird nachgefragt.
   */
  private fremderCode(code: string, ort: string): void {
    const klein = code.toLowerCase();
    if (klein.includes('.auditwall')) this.befund.auditUnclear = true;
    if (klein.includes('disableallhooks')) this.befund.recordingOff = true;
    const nenntHome = /home|expanduser/.test(klein);
    for (const treffer of code.matchAll(LITERAL_RE)) {
      const text = treffer[2] as string;
      const pfad = this.absolut(text, ort);
      const stelle = teile(pfad);
      // `'s*'` oder `'.*'` ist eher ein regulärer Ausdruck als eine Datei.
      const name = teile(text).at(-1) ?? '';
      if (!hatMuster(name) || name.replace(/\[[^\]]*\]|[*?.]/g, '').length >= 3) {
        if (isSecretToRead(pfad)) this.befund.secretRead = true;
        if (istHookDatei(stelle)) this.befund.recordingOff = true;
      }
      const { darin, stamm, vage, schluessel } = this.auditLage(pfad);
      if (schluessel === 'datei') this.befund.auditKeyRead = true;
      if ((darin || stamm) && !vage) this.befund.auditUnclear = true;
      if (nenntHome && this.wurzeln.some((wurzel) => wurzel.at(-1) === text.toLowerCase())) {
        this.befund.auditUnclear = true;
      }
    }
  }

  /** Aufrufe von AuditWall selbst. Lesende Befehle sind frei. */
  private auditwall(tokens: readonly string[], programm: string, ort: string): boolean {
    const stelle = tokens.slice(0, 6).findIndex(
      (token) =>
        /(?:^|\/)auditwall(?:-hook)?(?:\.[cm]?js)?(?:@[\w.-]+)?$/i.test(token) &&
        // Der Ablageordner heißt genauso, ist aber kein Programm. Ein bloßer Name
        // meint das Programm, außer hinter einem Interpreter.
        ((!token.includes('/') && !INTERPRETER.has(programm)) ||
          !this.auditLage(this.absolut(token, ort)).stamm),
    );
    if (stelle === -1) return false;
    const direkt = stelle === 0;
    if (!direkt && !INTERPRETER.has(programm) && !/^(?:pnpm|yarn|npm)$/.test(programm)) {
      return false;
    }
    const befehl = tokens.slice(stelle + 1).find((token) => !istFlag(token));
    const istHook = /-hook(?:\.[cm]?js)?$/i.test(tokens[stelle] as string);
    const eingriff = istHook || (befehl !== undefined && AUDITWALL_EINGRIFFE.has(befehl));
    if (eingriff) this.befund.recordingOff = true;
    if (direkt) return true;
    // Weiter hinten ist der Name nur das Argument eines anderen Programms.
    const davor = tokens.slice(1, stelle).filter((token) => !istFlag(token));
    return davor.every((token) => token === 'run');
  }

  private claude(seg: CommandSegment, args: readonly string[]): void {
    const abgeschaltet = args.some(
      (arg) => OHNE_HOOKS_RE.test(arg) || /disableallhooks/i.test(arg),
    );
    const umgelenkt = seg.tokens.some((token) =>
      /^(?:CLAUDE_CONFIG_DIR|CLAUDE_CODE_SIMPLE|CLAUDE_CODE_SAFE_MODE|AUDITWALL_HOME)=/.test(token),
    );
    if (abgeschaltet || umgelenkt) this.befund.recordingOff = true;
  }

  // ---- Bewertung ----------------------------------------------------------

  private zugriff(worte: readonly string[], art: Art, ort: string, rekursiv = false): void {
    for (const wort of worte) {
      const formen = art === 'unklar' ? pfadformen(wort) : [wort];
      for (const form of formen) {
        if (form === '' || (istFlag(form) && art !== 'ziel')) continue;
        for (const variante of this.setzeEin(form)) {
          const pfad = this.absolut(variante, ort);
          if (art === 'ziel' || art === 'aendern') {
            this.befund.writes.push({ wort: variante, pfad });
          }
          this.bewerte({ pfad, art, rekursiv });
        }
      }
    }
  }

  private bewerte({ pfad, art, rekursiv }: Zugriff): void {
    if (art === 'name') return;
    const { befund } = this;
    const stelle = teile(pfad);
    const { darin, stamm, umfasst, vage, schluessel } = this.auditLage(pfad);
    const veraendert = ['aendern', 'eingriff', 'loeschen', 'ziel'].includes(art);

    if (veraendert && (darin || stamm)) befund.auditChange = true;
    if (art === 'loeschen' && umfasst) befund.auditChange = true;
    if (!veraendert && schluessel === 'datei') befund.auditKeyRead = true;
    const alles = rekursiv || stelle.includes('**');
    if (art === 'inhalt' && alles && schluessel === 'ordner') befund.auditUnclear = true;
    if (art === 'unklar' && (darin || stamm) && !vage) befund.auditUnclear = true;

    if (art === 'inhalt' && isSecretToRead(pfad)) befund.secretRead = true;
    if (art !== 'inhalt' && istHookDatei(stelle)) befund.recordingOff = true;
    if (art === 'loeschen' && istAgentenOrdner(stelle)) befund.recordingOff = true;
  }

  /** `cp settings.json .claude/` und `cp -R vorlage/.claude .` ändern die Hooks auch. */
  private hookOrdnerAlsZiel(
    quellen: readonly string[],
    ziel: string,
    ort: string,
    rekursiv: boolean,
  ): void {
    const zielStelle = teile(this.absolut(ziel, ort));
    for (const quelle of quellen) {
      const stelle = teile(this.absolut(quelle, ort));
      const name = stelle.at(-1);
      if (name === undefined) continue;
      if (istAgentenOrdner(zielStelle) && istHookDatei([...zielStelle, name])) {
        this.befund.recordingOff = true;
      }
      if (rekursiv && istAgentenOrdner(stelle)) this.befund.recordingOff = true;
    }
  }

  /**
   * Lage eines Pfads zum Ablageordner. Geschützt sind dort `.auditwall` und die
   * Sitzungsordner, damit ein weit gefasster Ablageordner (etwa das ganze
   * Projekt) die übrige Arbeit nicht sperrt.
   */
  private auditLage(pfad: string): {
    darin: boolean;
    /** Zwischen Ablageordner und Akten: `~/AuditWall`, `~/AuditWall/projekt`. */
    stamm: boolean;
    /** Ein Ordner oberhalb des Ablageordners. */
    umfasst: boolean;
    /** Nur ein Stern trifft den Ablageordner, etwa `*` in seinem Elternordner. */
    vage: boolean;
    schluessel: 'datei' | 'ordner' | null;
  } {
    const erg = {
      darin: false,
      stamm: false,
      umfasst: false,
      vage: false,
      schluessel: null as 'datei' | 'ordner' | null,
    };
    if (this.wurzeln.length === 0) return erg;
    const stelle = teile(pfad);
    for (const wurzel of this.wurzeln) {
      const konfig = lage(stelle, [...wurzel, '.auditwall']);
      const akten = lage(stelle, [...wurzel, '*', 'sessions', '????-??-??']);
      if (konfig === null && akten === null) continue;
      const vage = stelle.slice(0, wurzel.length).some(nurSterne);
      erg.vage ||= vage;
      if (konfig === 'darin' || akten === 'darin') erg.darin = true;
      else if (stelle.length >= wurzel.length) erg.stamm = true;
      else erg.umfasst = true;
      const schluessel = lage(stelle, [...wurzel, '.auditwall', SCHLUESSEL]);
      if (schluessel === null) continue;
      // Hinter `**` zählt der Name: `**/*.pem` trifft den Schlüssel, `**/*.json` nicht.
      const name = stelle.at(-1) as string;
      const passend = !stelle.includes('**') || nurSterne(name) || passt(name, SCHLUESSEL);
      if (schluessel === 'darin' && !vage) {
        if (passend) erg.schluessel = 'datei';
      } else if (passend && stelle.length >= wurzel.length) erg.schluessel ??= 'ordner';
    }
    return erg;
  }

  // ---- Verzeichnisse, Pfade und Variablen ---------------------------------

  private ort(seg: CommandSegment): string {
    const eigener = this.orte.get(seg.scope ?? 0);
    if (eigener !== undefined) return eigener;
    const geerbt = this.orte.get(seg.parentScope ?? 0) ?? this.ctx.cwd;
    this.orte.set(seg.scope ?? 0, geerbt);
    return geerbt;
  }

  private wechsle(
    seg: CommandSegment,
    ort: string,
    programm: string,
    args: readonly string[],
  ): void {
    const scope = seg.scope ?? 0;
    const ziel = args.find((arg) => arg !== '--' && !istFlag(arg));
    const zurueck = programm === 'popd' || ziel === '-';
    const neu = zurueck
      ? (this.vorherigerOrt.get(scope) ?? ort)
      : this.absolut(this.setzeEin(ziel ?? '~')[0] as string, ort);
    this.vorherigerOrt.set(scope, ort);
    this.orte.set(scope, neu);
  }

  private absolut(wort: string, ort: string): string {
    let pfad = wort
      .replace(
        /^\$(?:AUDITWALL_HOME(?=\/|$)|\{AUDITWALL_HOME\})/,
        () => this.ctx.auditRoots[0] ?? '',
      )
      .replace(/^(?:\$PWD(?=\/|$)|\$\{PWD\}|~\+(?=\/|$))/, () => ort)
      .replace(/^~([\w.-]+)(?=\/|$)/, (_, name: string) =>
        path.join(path.dirname(this.home), name),
      );
    pfad = path.resolve(ort, expandHome(pfad, this.home));
    // Andere Namen für dieselben Dateien: macOS-Datenvolume, Linux-/proc.
    return pfad.replace(/^(?:\/System\/Volumes\/Data|\/proc\/[\w-]+\/root)(?=\/)/i, '');
  }

  private merkeZuweisungen(seg: CommandSegment, ort: string, programm: string): void {
    const deklariert = /^(?:export|declare|local|readonly|typeset)$/.test(programm);
    for (const token of seg.tokens) {
      const treffer = ZUWEISUNG_RE.exec(token);
      if (treffer === null) {
        if (deklariert) continue;
        break;
      }
      const [, name, wert] = treffer as unknown as [string, string, string];
      this.merke(name, [wert]);
      // Vor einem Programm landet der Wert in dessen Umgebung.
      if (programm !== '' && !deklariert && name !== 'AUDITWALL_HOME') {
        this.zugriff([wert], 'unklar', ort);
      }
    }
  }

  private merke(name: string, werte: readonly string[]): void {
    const bisher = this.werte.get(name) ?? [];
    for (const wert of werte) {
      for (const text of this.setzeEin(wert)) {
        for (const teil of new Set([text, ...text.split(/\s+/)])) {
          if (teil === '' || bisher.includes(teil)) continue;
          if (bisher.length >= MAX_WERTE || teil.length > MAX_WERT_LAENGE) {
            this.befund.truncated ||= bisher.length >= MAX_WERTE && isSecretToRead(teil);
            continue;
          }
          bisher.push(teil);
        }
      }
    }
    this.werte.set(name, bisher);
  }

  /** Ersetzt bekannte Variablen; aus mehreren Werten werden mehrere Varianten. */
  private setzeEin(wort: string): string[] {
    if (this.werte.size === 0 || !wort.includes('$')) return [wort];
    let ergebnis = [''];
    let ab = 0;
    for (const treffer of wort.matchAll(VARIABLE_RE)) {
      const werte = this.werte.get((treffer[1] ?? treffer[2]) as string);
      if (werte === undefined || werte.length === 0) continue;
      const davor = wort.slice(ab, treffer.index);
      ab = treffer.index + treffer[0].length;
      ergebnis = ergebnis.flatMap((anfang) => werte.map((wert) => anfang + davor + wert));
      this.varianten += ergebnis.length;
      if (ergebnis.length > MAX_WERTE * 4 || this.varianten > MAX_VARIANTEN) {
        this.befund.truncated = true;
        return [wort];
      }
    }
    if (ab === 0) return [wort];
    const rest = wort.slice(ab);
    return ergebnis.map((anfang) => anfang + rest);
  }
}

/** Trennt bei `cp`, `mv`, `ln` und ähnlichen die Quellen vom Ziel. */
function quellenUndZiel(args: readonly string[]): { quellen: string[]; ziel: string | undefined } {
  const operanden: string[] = [];
  let ziel: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] as string;
    if (arg === '-t' || arg === '--target-directory') {
      ziel = args[i + 1];
      i += 1;
    } else if (arg.startsWith('--target-directory=')) ziel = arg.slice(arg.indexOf('=') + 1);
    else if (!istFlag(arg)) operanden.push(arg);
  }
  if (ziel === undefined && operanden.length > 1) ziel = operanden.pop();
  return { quellen: operanden, ziel };
}

/** Das Wort hinter dem ersten passenden Schalter. */
function nachSchalter(args: readonly string[], schalter: RegExp): string | undefined {
  const stelle = args.findIndex((arg) => schalter.test(arg));
  return stelle === -1 ? undefined : args[stelle + 1];
}

/** Wohin `tar` schreibt: beim Packen das Archiv, beim Entpacken der Ordner. */
function tarZiel(args: readonly string[]): string[] {
  // Die Schalter stehen vorn auch ohne Strich: `tar xzf a.tgz`.
  const schalter = [`-${(args[0] ?? '').replace(/^-/, '')}`, ...args.slice(1)];
  if (hatKurzflag(schalter, /x/) || args.includes('--extract')) {
    const ordner = nachSchalter(args, /^(?:-C|--directory)$/);
    const gleich = args.find((arg) => arg.startsWith('--directory='));
    return [ordner ?? gleich?.slice(gleich.indexOf('=') + 1) ?? '.'];
  }
  if (!hatKurzflag(schalter, /[cru]/) && !args.includes('--create')) return [];
  const archiv = nachSchalter(schalter, /^(?:-[A-Za-z]*f|--file)$/);
  const gleich = args.find((arg) => arg.startsWith('--file='));
  const ziel = archiv ?? gleich?.slice(gleich.indexOf('=') + 1);
  return ziel === undefined || ziel === '-' ? [] : [ziel];
}

/** Zugriff, den ein eingebautes Werkzeug auf die genannten Pfade nimmt. */
const ART_JE_WERKZEUG: Readonly<Record<ToolKind, Art>> = {
  read: 'inhalt',
  search: 'inhalt',
  list: 'name',
  write: 'ziel',
  edit: 'ziel',
  shell: 'ziel',
  network: 'ziel',
  other: 'ziel',
};

/**
 * Ordnet ein Werkzeug ein. Werkzeuge von MCP-Servern verraten ihre Wirkung nur
 * im Namen; was nicht nach Lesen klingt, gilt als Schreiben.
 */
function werkzeugArt(toolName: string): Art {
  const mcp = parseMcpToolName(toolName);
  if (mcp === null) return ART_JE_WERKZEUG[toolKind(toolName)];
  const name = mcp.tool.toLowerCase();
  if (toolKind(name) !== 'other') return ART_JE_WERKZEUG[toolKind(name)];
  if (/^(?:list|stat|info|exists|directory|tree)|_info$|_tree$/.test(name)) return 'name';
  return /^(?:read|get|open|view|cat|grep|search|load|fetch|find)/.test(name) ? 'inhalt' : 'ziel';
}

const ergebnisse = new WeakMap<PolicyContext, FileAccess>();

/** Dateizugriffe der Aktion; je Kontext nur einmal berechnet. */
export function analyzeFileAccess(ctx: PolicyContext): FileAccess {
  let befund = ergebnisse.get(ctx);
  if (befund === undefined) {
    befund = new Pruefung(ctx).laufe();
    ergebnisse.set(ctx, befund);
  }
  return befund;
}
