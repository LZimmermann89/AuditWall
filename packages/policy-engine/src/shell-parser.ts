/**
 * Liest ein Bash- oder zsh-Kommando und liefert die einzelnen einfachen
 * Befehle in Ausführungsreihenfolge.
 *
 * Der Leser geht einmal von links nach rechts durch den Text und kennt dabei
 * Anführungen (`'…'`, `"…"`, `$'…'`), Backslash, Kommentare, Here-Dokumente,
 * Umlenkungen, Substitutionen, Rechenausdrücke, Gruppen und Schlüsselwörter.
 * Was die Shell nur als Text behandelt, wird kein Befehl; was sie ausführt,
 * steht als eigener Befehl in der Liste, auch hinter `then`, `do` oder `{`.
 *
 * Grenze: Variablen, Aliase und erst zur Laufzeit entstehender Code werden
 * nicht aufgelöst. Bleibt am Ende etwas offen (Anführung, Klammer, `case`),
 * meldet {@link ParseState.truncated}, dass die Lesart unsicher ist.
 */

/** Operator, der einem Befehl vorausging. */
export type SegmentOperator = '' | '|' | '&&' | '||' | ';' | '&' | 'newline' | 'subst';

/** Ein Wort nach dem Entfernen von Anführungen und Backslashes. */
export interface ShellWord {
  text: string;
  /** Enthielt das Wort Anführungen oder Backslashes? */
  quoted: boolean;
}

/** Ein einfacher Befehl. */
export interface ShellCommand {
  /** Programm und Argumente, ohne Schlüsselwörter und Umlenkungen. */
  words: ShellWord[];
  operator: SegmentOperator;
  /** Kennung der Shell-Umgebung: Ein `cd` wirkt nur in seiner eigenen. */
  scope: number;
  parentScope: number;
  /** Dateien, in die der Befehl umleitet. */
  writeRedirects: string[];
  /** Dateien, aus denen der Befehl liest (`< datei`). */
  readRedirects: string[];
  /** Hat der Befehl überhaupt eine Umlenkung? */
  redirected: boolean;
  /** Text aus Here-Dokumenten und Here-Strings. */
  stdin: string[];
  /** Befehle aus Substitutionen in diesem Befehl. */
  nested: ShellCommand[];
  /** Der Programmname entsteht erst zur Laufzeit. */
  dynamicProgram: boolean;
}

/** Gemeinsamer Zustand aller Leseläufe zu einem Kommando. */
export interface ParseState {
  nextScope: number;
  /** Tiefe erschöpft oder Text unvollständig: Das Ergebnis kann lückenhaft sein. */
  truncated: boolean;
}

/**
 * Größte Verschachtelung von Substitutionen. Tiefer wird nicht abgestiegen,
 * damit der Aufrufstapel nicht überläuft; das Ergebnis gilt dann als unsicher.
 */
export const MAX_SUBSTITUTION_DEPTH = 25;

/** Steht für das unbekannte Ergebnis einer Substitution mitten im Wort. */
const PLATZHALTER = '$()';
/** So ersetzt die Shell `<(…)` und `>(…)`. */
const PROZESS_DATEI = '/dev/fd/63';
/** Rückgabe, wenn an der Stelle eine Substitution stand. */
const SUBST = Symbol('subst');

const LEERRAUM = new Set([' ', '\t', '\r', '\f', '\v']);
const DATEINUMMER_RE = /^(?:\d+|\{[A-Za-z_]\w*\})$/;
const NUR_DATEINUMMER_RE = /^(?:\d+-?|-)$/;
const FELD_RE = /^[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=$/;
const FELDINDEX_RE = /^[A-Za-z_]\w*\[[^\]]*$/;
const ZUWEISUNG_RE = /^[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=/;

/** Wörter, hinter denen unmittelbar ein Befehl steht. */
const VOR_BEFEHL = new Set([
  'if',
  'then',
  'elif',
  'else',
  'fi',
  'while',
  'until',
  'do',
  'done',
  '!',
  '{',
  '}',
]);
/** Alles, was nach `time` eine zusammengesetzte Anweisung einleitet. */
const NACH_TIME = new Set([...VOR_BEFEHL, 'for', 'select', 'case', 'function', '[[', 'time']);

type Umlenkung = 'schreiben' | 'schreiben-oder-nummer' | 'lesen' | 'text' | 'sonstige';

interface Rahmen {
  scope: number;
  parentScope: number;
  /** Offene `case`-Anweisungen. */
  faelle: number;
  /** Als Nächstes steht ein `case`-Muster (oder `esac`). */
  muster: boolean;
  /** `case WORT` gelesen, `in` steht noch aus. */
  kopf: boolean;
}

interface Heredoc {
  befehl: ShellCommand;
  ende: string;
  woertlich: boolean;
  tabs: boolean;
}

function anhaengen(ziel: ShellCommand[], quelle: readonly ShellCommand[]): void {
  for (const befehl of quelle) ziel.push(befehl);
}

function istWort(wort: ShellWord | undefined, text: string): boolean {
  return wort !== undefined && !wort.quoted && wort.text === text;
}

/** Index des ersten Worts, das kein Schlüsselwort mehr ist. */
function nachSchluesselwoertern(words: readonly ShellWord[]): number {
  let i = 0;
  for (;;) {
    const wort = words[i];
    if (wort === undefined || wort.quoted) return i;
    const naechstes = words[i + 1];
    if (wort.text === '}' && istWort(naechstes, 'always')) i += 2;
    else if (VOR_BEFEHL.has(wort.text)) i += 1;
    else if (wort.text === 'function' && naechstes !== undefined) i += 2;
    else if (wort.text === 'coproc') i += istWort(words[i + 2], '{') ? 2 : 1;
    else if (wort.text === 'repeat' && /^[\d$]/.test(naechstes?.text ?? '')) i += 2;
    else if (
      (wort.text === 'for' || wort.text === 'select' || wort.text === 'foreach') &&
      (istWort(words[i + 2], 'do') || istWort(words[i + 2], '{'))
    ) {
      i += 3;
    } else if (wort.text === 'time') {
      const j = istWort(naechstes, '-p') ? i + 2 : i + 1;
      const danach = words[j];
      if (danach === undefined || danach.quoted || !NACH_TIME.has(danach.text)) return i;
      i = j;
    } else return i;
  }
}

/** `präfix{a,b}suffix` in seine Wörter, `null` bei allem Verschachtelten. */
function klammerliste(text: string): string[] | null {
  const auf = text.indexOf('{');
  if (auf > 0 && text[auf - 1] === '$') return null;
  const zu = text.indexOf('}', auf + 1);
  if (auf === -1 || zu === -1) return null;
  const innen = text.slice(auf + 1, zu);
  const vorne = text.slice(0, auf);
  const hinten = text.slice(zu + 1);
  if (!innen.includes(',') || /[{}]/.test(vorne + innen + hinten)) return null;
  return innen.split(',').map((teil) => vorne + teil + hinten);
}

/**
 * Entfernt Schlüsselwörter und löst auf, was ohne Ausführung feststeht:
 * `{rm,-rf,x}` und `{rm -rf x}` (zsh) laufen beide als `rm`.
 */
function bereinigeWoerter(befehl: ShellCommand): void {
  const words = befehl.words.slice(nachSchluesselwoertern(befehl.words)).flatMap((wort) => {
    const teile = wort.quoted ? null : klammerliste(wort.text);
    return teile === null ? [wort] : teile.map((text) => ({ text, quoted: false }));
  });
  const erstes = words[0];
  if (erstes !== undefined && !erstes.quoted && /^\{./.test(erstes.text)) {
    words[0] = { text: erstes.text.slice(1), quoted: false };
    const letztes = words[words.length - 1] as ShellWord;
    if (!letztes.quoted && letztes.text.endsWith('}')) {
      words[words.length - 1] = { text: letztes.text.slice(0, -1), quoted: false };
    }
  }
  befehl.words = words;
}

const ESCAPES: Record<string, string> = {
  a: '\x07',
  b: '\b',
  e: '\x1b',
  E: '\x1b',
  f: '\f',
  n: '\n',
  r: '\r',
  t: '\t',
  v: '\v',
};

function zeichen(code: number): string {
  return code <= 0x10ffff ? String.fromCodePoint(code) : '';
}

class Leser {
  private readonly src: string;
  private readonly state: ParseState;
  private pos = 0;
  private heredocs: Heredoc[] = [];
  /** Endmarken, die ab hier nicht mehr vorkommen (hält das Lesen linear). */
  private readonly fehlendeEnden = new Set<string>();
  private offenesDocGelesen = false;
  /** Rest an Zeichen, die für das Vorausschauen verbraucht werden dürfen. */
  private vorschau: number;

  constructor(src: string, state: ParseState) {
    this.src = src;
    this.state = state;
    this.vorschau = src.length * 20 + 1000;
  }

  /** Liest Befehle bis zum Textende oder bis zur schließenden Klammer. */
  liste(
    bisKlammer: boolean,
    tiefe: number,
    scope: number,
    parentScope: number,
    nurSubstitutionen = false,
  ): ShellCommand[] {
    const { src, state } = this;
    const out: ShellCommand[] = [];
    let rahmen: Rahmen = { scope, parentScope, faelle: 0, muster: false, kopf: false };
    const aeussere: Rahmen[] = [];
    let wort: string | null = null;
    let quoted = false;
    let umlenkung: Umlenkung | null = null;
    let imTest = false;
    let imRegex = false;

    const neu = (operator: SegmentOperator): ShellCommand => ({
      words: [],
      operator,
      scope: rahmen.scope,
      parentScope: rahmen.parentScope,
      writeRedirects: [],
      readRedirects: [],
      redirected: false,
      stdin: [],
      nested: [],
      dynamicProgram: false,
    });
    let befehl = neu('');

    const istFallKopf = (): boolean => {
      const start = nachSchluesselwoertern(befehl.words);
      if (rahmen.kopf && istWort(befehl.words[start], 'in')) return true;
      return istWort(befehl.words[start], 'case') && istWort(befehl.words[start + 2], 'in');
    };

    /** Steht hier ein `case`-Muster? `esac` an dieser Stelle beendet das `case`. */
    const istMuster = (): boolean =>
      (rahmen.muster && !istWort(befehl.words[0], 'esac')) || istFallKopf();

    const wortEnde = (): void => {
      if (wort === null) return;
      const fertig: ShellWord = { text: wort, quoted };
      wort = null;
      quoted = false;
      if (umlenkung !== null) {
        const art = umlenkung;
        umlenkung = null;
        if (art === 'text') befehl.stdin.push(fertig.text);
        else if (art === 'lesen') befehl.readRedirects.push(fertig.text);
        else if (
          fertig.text !== '' &&
          (art === 'schreiben' ||
            (art === 'schreiben-oder-nummer' && !NUR_DATEINUMMER_RE.test(fertig.text)))
        ) {
          befehl.writeRedirects.push(fertig.text);
        }
        return;
      }
      if (!imTest && istWort(fertig, '[[')) {
        imTest = nachSchluesselwoertern(befehl.words) === befehl.words.length;
      }
      imRegex = imTest && istWort(fertig, '=~');
      befehl.words.push(fertig);
      if (imTest && istWort(fertig, ']]')) {
        imTest = false;
        befehlEnde(';');
      }
    };

    const befehlEnde = (operator: SegmentOperator, anKlammer = false): void => {
      wortEnde();
      umlenkung = null;
      const { words } = befehl;
      if (words.length === 0 && !befehl.redirected && befehl.nested.length === 0) {
        // Vor einer Klammer und nach `|`, `&&`, `||` am Zeilenende gilt der
        // bisherige Operator weiter.
        const weiter = operator === 'newline' && /^(?:\||&&|\|\|)$/.test(befehl.operator);
        befehl = neu(anKlammer || weiter ? befehl.operator : operator);
        return;
      }
      const erstes = words[nachSchluesselwoertern(words)];
      if (istFallKopf()) {
        rahmen.faelle += 1;
        rahmen.muster = true;
        rahmen.kopf = false;
      } else if (words.length > 0) {
        rahmen.kopf = istWort(erstes, 'case');
        rahmen.muster = false;
        if (istWort(erstes, 'esac')) rahmen.faelle = Math.max(0, rahmen.faelle - 1);
      }
      if (nurSubstitutionen) anhaengen(out, befehl.nested);
      else {
        bereinigeWoerter(befehl);
        out.push(befehl);
      }
      befehl = neu(operator);
    };

    /** Nimmt das Ergebnis einer Substitution in das laufende Wort auf. */
    const nachSubstitution = (): void => {
      if ((wort !== null && wort !== '') || umlenkung !== null) {
        wort = (wort ?? '') + PLATZHALTER;
        return;
      }
      const naechstes = src[this.pos];
      const wortFertig = naechstes === undefined || /[\s;|&()<>]/.test(naechstes);
      const davor = befehl.words.slice(nachSchluesselwoertern(befehl.words));
      if (wortFertig && davor.every((w) => !w.quoted && ZUWEISUNG_RE.test(w.text))) {
        befehl.dynamicProgram = true;
      }
      wortEnde();
    };

    while (this.pos < src.length) {
      const ch = src[this.pos] as string;
      const folgt = src[this.pos + 1];

      if (LEERRAUM.has(ch)) {
        wortEnde();
        this.pos += 1;
        continue;
      }
      if (ch === '\n') {
        befehlEnde('newline');
        this.pos += 1;
        this.leseHeredocs(tiefe);
        continue;
      }
      if (ch === '#' && wort === null) {
        const ende = src.indexOf('\n', this.pos);
        this.pos = ende === -1 ? src.length : ende;
        continue;
      }

      if (ch === '(') {
        if (wort === null && rahmen.muster && befehl.words.length === 0) {
          this.pos += 1;
          continue;
        }
        if (wort === '=' && !quoted && tiefe < MAX_SUBSTITUTION_DEPTH) {
          // `=(befehl)` ist die Prozess-Substitution der zsh mit Zwischendatei.
          this.pos += 1;
          anhaengen(befehl.nested, this.liste(true, tiefe + 1, state.nextScope++, rahmen.scope));
          wort = PROZESS_DATEI;
          continue;
        }
        if (wort !== null) {
          const start = nachSchluesselwoertern(befehl.words);
          if (
            !quoted &&
            start >= befehl.words.length - (istWort(befehl.words[0], 'function') ? 1 : 0)
          ) {
            let j = this.pos + 1;
            while (src[j] === ' ' || src[j] === '\t') j += 1;
            if (src[j] === ')') {
              // `name()` beginnt eine Funktion, der Rumpf folgt als Gruppe.
              wort = null;
              befehl.words = [];
              this.pos = j + 1;
              continue;
            }
          }
          if (!quoted && FELD_RE.test(wort) && tiefe < MAX_SUBSTITUTION_DEPTH) {
            this.pos += 1;
            anhaengen(
              befehl.nested,
              this.liste(true, tiefe + 1, rahmen.scope, rahmen.parentScope, true),
            );
            wort += '()';
            continue;
          }
          if (befehl.words.length > 0 || umlenkung !== null) {
            wort += this.klammerText(befehl.nested, tiefe, rahmen.scope);
            continue;
          }
        } else if (imRegex) {
          wort = this.klammerText(befehl.nested, tiefe, rahmen.scope);
          continue;
        } else if (folgt === '(' && this.istRechenausdruck(this.pos + 2)) {
          this.pos += 2;
          this.rechenausdruck('(', ')', 2, befehl.nested, tiefe, rahmen.scope);
          befehlEnde(';');
          continue;
        }
        befehlEnde(';', true);
        aeussere.push(rahmen);
        rahmen = {
          scope: state.nextScope++,
          parentScope: rahmen.scope,
          faelle: 0,
          muster: false,
          kopf: false,
        };
        befehl = neu(befehl.operator);
        this.pos += 1;
        continue;
      }

      if (ch === ')') {
        wortEnde();
        if (istMuster()) {
          if (istFallKopf()) rahmen.faelle += 1;
          rahmen.muster = false;
          rahmen.kopf = false;
          befehl.words = [];
          befehlEnde(';');
          this.pos += 1;
          continue;
        }
        befehlEnde(';');
        this.pos += 1;
        const vorheriger = aeussere.pop();
        if (vorheriger !== undefined) {
          if (rahmen.faelle > 0) state.truncated = true;
          rahmen = vorheriger;
          befehl = neu(';');
          continue;
        }
        if (bisKlammer) {
          if (rahmen.faelle > 0 || imTest) state.truncated = true;
          return out;
        }
        state.truncated = true;
        continue;
      }

      if (ch === ';') {
        befehlEnde(';');
        this.pos += 1;
        if (rahmen.faelle > 0 && (folgt === ';' || folgt === '&' || folgt === '|')) {
          this.pos += src[this.pos + 1] === '&' ? 2 : 1;
          rahmen.muster = true;
        }
        continue;
      }
      if (ch === '&') {
        if (folgt === '>') {
          wortEnde();
          umlenkung = 'schreiben';
          befehl.redirected = true;
          this.pos += src[this.pos + 2] === '>' ? 3 : 2;
          continue;
        }
        befehlEnde(folgt === '&' ? '&&' : '&');
        this.pos += folgt === '&' ? 2 : 1;
        continue;
      }
      if (ch === '|') {
        if (imRegex) {
          wort = (wort ?? '') + ch;
          this.pos += 1;
          continue;
        }
        if (folgt !== '|' && folgt !== '&') {
          wortEnde();
          if (istMuster()) {
            this.pos += 1;
            continue;
          }
        }
        befehlEnde(folgt === '|' ? '||' : '|');
        this.pos += folgt === '|' || folgt === '&' ? 2 : 1;
        continue;
      }

      if (ch === '<' || ch === '>') {
        if (folgt === '(' && tiefe < MAX_SUBSTITUTION_DEPTH) {
          this.pos += 2;
          anhaengen(befehl.nested, this.liste(true, tiefe + 1, state.nextScope++, rahmen.scope));
          wort = (wort ?? '') + PROZESS_DATEI;
          continue;
        }
        if (folgt === '(') state.truncated = true;
        if (ch === '<' && folgt === '<' && wort !== null && !quoted && FELDINDEX_RE.test(wort)) {
          // `a[1<<2]=3` ist eine Rechnung, kein Here-Dokument.
          wort += '<<';
          this.pos += 2;
          continue;
        }
        if (wort !== null && !quoted && umlenkung === null && DATEINUMMER_RE.test(wort)) {
          wort = null;
        } else wortEnde();
        umlenkung = this.umlenkung(befehl);
        befehl.redirected = true;
        continue;
      }

      if (ch === "'") {
        wort = (wort ?? '') + this.einfach();
        quoted = true;
        continue;
      }
      if (ch === '"') {
        wort = (wort ?? '') + this.doppelt(befehl.nested, tiefe, rahmen.scope);
        quoted = true;
        continue;
      }
      if (ch === '\\') {
        if (folgt !== undefined && folgt !== '\n') {
          wort = (wort ?? '') + folgt;
          quoted = true;
        }
        this.pos += 2;
        continue;
      }
      if (ch === '$' && folgt === "'") {
        wort = (wort ?? '') + this.ansi();
        quoted = true;
        continue;
      }
      if (ch === '$' || ch === '`') {
        const teil =
          ch === '$'
            ? this.dollar(befehl.nested, tiefe, rahmen.scope, false)
            : this.rueckwaerts(befehl.nested, tiefe, rahmen.scope, false);
        if (teil === SUBST) nachSubstitution();
        else if (teil !== '') wort = (wort ?? '') + teil;
        continue;
      }

      wort = (wort ?? '') + ch;
      this.pos += 1;
    }

    befehlEnde('');
    if (bisKlammer || aeussere.length > 0 || rahmen.faelle > 0 || imTest) state.truncated = true;
    return out;
  }

  /** Text, in dem nur Substitutionen wirken (Rumpf eines Here-Dokuments). */
  text(nested: ShellCommand[], tiefe: number, scope: number): void {
    while (this.pos < this.src.length) this.stueck(nested, tiefe, scope);
  }

  /** Überspringt ein Zeichen, eine Maskierung oder eine Substitution. */
  private stueck(nested: ShellCommand[], tiefe: number, scope: number): void {
    const ch = this.src[this.pos];
    if (ch === '\\') this.pos += 2;
    else if (ch === '$') this.dollar(nested, tiefe, scope, true);
    else if (ch === '`') this.rueckwaerts(nested, tiefe, scope, true);
    else this.pos += 1;
  }

  /** Liest den Umlenkungsoperator; das Ziel ist das nächste Wort. */
  private umlenkung(befehl: ShellCommand): Umlenkung | null {
    const { src } = this;
    const rest = src.slice(this.pos, this.pos + 3);
    if (rest === '<<<') {
      this.pos += 3;
      return 'text';
    }
    if (rest.startsWith('<<')) {
      const tabs = rest === '<<-';
      this.pos += tabs ? 3 : 2;
      this.heredocEnde(befehl, tabs);
      return null;
    }
    if (rest.startsWith('<>')) {
      this.pos += 2;
      return 'schreiben';
    }
    if (rest.startsWith('<')) {
      const nummer = rest[1] === '&';
      this.pos += nummer ? 2 : 1;
      return nummer ? 'sonstige' : 'lesen';
    }
    if (rest.startsWith('>&')) {
      this.pos += 2;
      return 'schreiben-oder-nummer';
    }
    this.pos += rest.startsWith('>>') ? 2 : 1;
    // `>|` (bash, zsh) und `>!` (zsh) überschreiben auch geschützte Dateien.
    if (src[this.pos] === '|' || src[this.pos] === '!') this.pos += 1;
    return 'schreiben';
  }

  private heredocEnde(befehl: ShellCommand, tabs: boolean): void {
    const { src } = this;
    while (src[this.pos] === ' ' || src[this.pos] === '\t') this.pos += 1;
    let ende = '';
    let woertlich = false;
    while (this.pos < src.length) {
      const ch = src[this.pos] as string;
      if (/[\s;|&<>()]/.test(ch)) break;
      if (ch === "'") {
        ende += this.einfach();
        woertlich = true;
      } else if (ch === '"') {
        ende += this.doppelt([], MAX_SUBSTITUTION_DEPTH, 0);
        woertlich = true;
      } else if (ch === '\\') {
        ende += src[this.pos + 1] ?? '';
        woertlich = true;
        this.pos += 2;
      } else {
        ende += ch;
        this.pos += 1;
      }
    }
    if (ende !== '' || woertlich) this.heredocs.push({ befehl, ende, woertlich, tabs });
  }

  /**
   * Liest nach einem Zeilenende die Rümpfe der offenen Here-Dokumente. Fehlt
   * die Endmarke, bleibt der Text stehen und wird wie Befehle gelesen. Die
   * Shell nimmt ihn dann bis zum Ende als Rumpf und führt dessen Substitutionen
   * aus, deshalb werden sie zusätzlich gesucht.
   */
  private leseHeredocs(tiefe: number): void {
    const offen = this.heredocs;
    this.heredocs = [];
    for (const doc of offen) {
      const marke = `${doc.tabs ? '-' : ''}${doc.woertlich ? "'" : ''}${doc.ende}`;
      if (this.fehlendeEnden.has(marke)) continue;
      const rumpf = this.heredocRumpf(doc);
      if (rumpf === null) {
        this.fehlendeEnden.add(marke);
        if (!doc.woertlich && !this.offenesDocGelesen) {
          this.offenesDocGelesen = true;
          this.leseRumpf(this.src.slice(this.pos), doc, tiefe);
        }
        continue;
      }
      doc.befehl.stdin.push(rumpf);
      if (!doc.woertlich) this.leseRumpf(rumpf, doc, tiefe);
    }
  }

  private leseRumpf(rumpf: string, { befehl }: Heredoc, tiefe: number): void {
    new Leser(rumpf, this.state).text(befehl.nested, tiefe + 1, befehl.scope);
  }

  private heredocRumpf(doc: Heredoc): string | null {
    const { src } = this;
    const zeilen: string[] = [];
    let p = this.pos;
    while (p < src.length) {
      let zeile = '';
      for (;;) {
        const nl = src.indexOf('\n', p);
        const ende = nl === -1 ? src.length : nl;
        zeile += src.slice(p, ende);
        p = ende + 1;
        if (doc.woertlich || p > src.length) break;
        const schraeg = /\\+$/.exec(zeile.slice(-64));
        if (schraeg === null || schraeg[0].length % 2 === 0) break;
        zeile = zeile.slice(0, -1);
      }
      if (doc.tabs) zeile = zeile.replace(/^\t+/, '');
      if (zeile === doc.ende) {
        this.pos = Math.min(p, src.length);
        return zeilen.join('\n');
      }
      zeilen.push(zeile);
    }
    return null;
  }

  private einfach(): string {
    const ende = this.src.indexOf("'", this.pos + 1);
    if (ende === -1) this.state.truncated = true;
    const bis = ende === -1 ? this.src.length : ende;
    const text = this.src.slice(this.pos + 1, bis);
    this.pos = bis + 1;
    return text;
  }

  private doppelt(nested: ShellCommand[], tiefe: number, scope: number): string {
    const { src } = this;
    let text = '';
    this.pos += 1;
    while (this.pos < src.length) {
      const ch = src[this.pos] as string;
      if (ch === '"') {
        this.pos += 1;
        return text;
      }
      if (ch === '\\') {
        const folgt = src[this.pos + 1];
        if (folgt !== '\n') {
          text += folgt !== undefined && '"\\$`'.includes(folgt) ? folgt : ch + (folgt ?? '');
        }
        this.pos += 2;
      } else if (ch === '$' || ch === '`') {
        const teil =
          ch === '$'
            ? this.dollar(nested, tiefe, scope, true)
            : this.rueckwaerts(nested, tiefe, scope, true);
        text += teil === SUBST ? ' ' : teil;
      } else {
        text += ch;
        this.pos += 1;
      }
    }
    this.state.truncated = true;
    return text;
  }

  /** `$'…'` mit den Escape-Folgen von bash. */
  private ansi(): string {
    const { src } = this;
    let text = '';
    this.pos += 2;
    while (this.pos < src.length) {
      const ch = src[this.pos] as string;
      if (ch === "'") {
        this.pos += 1;
        return text;
      }
      if (ch !== '\\') {
        text += ch;
        this.pos += 1;
        continue;
      }
      const rest = src.slice(this.pos + 1, this.pos + 10);
      const zahl = /^(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8}))/.exec(rest);
      const oktal = /^[0-7]{1,3}/.exec(rest);
      if (zahl !== null) {
        text += zeichen(Number.parseInt((zahl[1] ?? zahl[2] ?? zahl[3]) as string, 16));
        this.pos += 1 + zahl[0].length;
      } else if (oktal !== null) {
        text += zeichen(Number.parseInt(oktal[0], 8) & 0xff);
        this.pos += 1 + oktal[0].length;
      } else if (rest.startsWith('c') && rest.length > 1) {
        text += zeichen(rest.charCodeAt(1) & 0x1f);
        this.pos += 3;
      } else {
        const folgt = rest[0] ?? '';
        text += ESCAPES[folgt] ?? (/[\\'"?]/.test(folgt) ? folgt : `\\${folgt}`);
        this.pos += 2;
      }
    }
    this.state.truncated = true;
    return text;
  }

  /** Alles, was mit `$` beginnt, außer `$'…'` außerhalb von Anführungen. */
  private dollar(
    nested: ShellCommand[],
    tiefe: number,
    scope: number,
    inAnfuehrung: boolean,
  ): string | typeof SUBST {
    const { src, state } = this;
    const folgt = src[this.pos + 1];
    if (folgt !== '(' && folgt !== '{' && folgt !== '[') {
      this.pos += 1;
      // `$"…"` ist eine gewöhnliche doppelte Anführung.
      return folgt === '"' && !inAnfuehrung ? '' : '$';
    }
    if (tiefe >= MAX_SUBSTITUTION_DEPTH) {
      state.truncated = true;
      this.pos += 1;
      return '';
    }
    if (folgt === '{') return this.parameter(nested, tiefe, scope, inAnfuehrung);
    if (folgt === '[') {
      this.pos += 2;
      this.rechenausdruck('[', ']', 1, nested, tiefe, scope);
      return SUBST;
    }
    if (src[this.pos + 2] === '(' && this.istRechenausdruck(this.pos + 3)) {
      this.pos += 3;
      this.rechenausdruck('(', ')', 2, nested, tiefe, scope);
      return SUBST;
    }
    this.pos += 2;
    anhaengen(nested, this.liste(true, tiefe + 1, state.nextScope++, scope));
    return SUBST;
  }

  /** `${…}` samt darin versteckter Substitutionen, als unveränderter Text. */
  private parameter(
    nested: ShellCommand[],
    tiefe: number,
    scope: number,
    inAnfuehrung: boolean,
  ): string {
    const { src, state } = this;
    const start = this.pos;
    this.pos += 2;
    // `${ befehl; }` und `${| befehl; }` führen in neuen Shells Befehle aus.
    const istBefehl = /[\s|]/.test(src[this.pos] ?? '');
    const name = /^[!#=^~+]?(?:[A-Za-z_]\w*|\d+|[@*#?$!-])/.exec(
      src.slice(this.pos, this.pos + 256),
    );
    if (name !== null) this.pos += name[0].length;
    if (src[this.pos] === '[') this.bis(']', inAnfuehrung, nested, tiefe, scope);
    this.bis('}', inAnfuehrung, nested, tiefe, scope);
    const text = src.slice(start, this.pos);
    if (istBefehl) {
      state.truncated = true;
      anhaengen(
        nested,
        parseShell(text.slice(2).replace(/^\|/, ''), state, tiefe + 1, state.nextScope++, scope),
      );
    }
    return text;
  }

  /**
   * Geht bis hinter `ende` und liest dabei Anführungen und Substitutionen.
   *
   * Innerhalb von `"${…}"` ist `'` je nach Shell und Version ein Zeichen oder
   * eine Anführung. Gibt beides nicht dasselbe Ende, gilt der Text als unklar.
   */
  private bis(
    ende: string,
    inAnfuehrung: boolean,
    nested: ShellCommand[],
    tiefe: number,
    scope: number,
  ): void {
    while (this.pos < this.src.length) {
      const ch = this.src[this.pos];
      if (ch === ende) {
        this.pos += 1;
        return;
      }
      if (ch === "'") {
        const text = this.einfach();
        if (inAnfuehrung && /[}"`$\\\]]/.test(text)) this.state.truncated = true;
      } else if (ch === '"') this.doppelt(nested, tiefe + 1, scope);
      else this.stueck(nested, tiefe + 1, scope);
    }
    this.state.truncated = true;
  }

  /** Klammern mitten im Wort: Muster wie `*(N)` oder `@(a|b)`, kein Befehl. */
  private klammerText(nested: ShellCommand[], tiefe: number, scope: number): string {
    const { src } = this;
    const start = this.pos;
    let offen = 0;
    while (this.pos < src.length) {
      const ch = src[this.pos];
      if (ch === "'") this.einfach();
      else if (ch === '"') this.doppelt(nested, tiefe, scope);
      else {
        this.stueck(nested, tiefe, scope);
        if (ch === '(') offen += 1;
        else if (ch === ')' && --offen === 0) return src.slice(start, this.pos);
      }
    }
    this.state.truncated = true;
    return src.slice(start);
  }

  /** `` `…` ``: Der Inhalt wird entmaskiert und eigenständig gelesen. */
  private rueckwaerts(
    nested: ShellCommand[],
    tiefe: number,
    scope: number,
    inAnfuehrung: boolean,
  ): string | typeof SUBST {
    const { src, state } = this;
    let inhalt = '';
    let zu = false;
    this.pos += 1;
    while (this.pos < src.length && !zu) {
      const ch = src[this.pos] as string;
      if (ch === '`') zu = true;
      else if (ch === '\\') {
        const folgt = src[this.pos + 1] ?? '';
        const maskiert = folgt !== '' && (inAnfuehrung ? '`$\\"' : '`$\\').includes(folgt);
        inhalt += maskiert ? folgt : ch + folgt;
        this.pos += 1;
      } else inhalt += ch;
      this.pos += 1;
    }
    if (!zu || tiefe >= MAX_SUBSTITUTION_DEPTH) state.truncated = true;
    if (tiefe < MAX_SUBSTITUTION_DEPTH) {
      anhaengen(nested, parseShell(inhalt, state, tiefe + 1, state.nextScope++, scope));
    }
    return SUBST;
  }

  /**
   * Schließen die beiden äußeren Klammern von `((` direkt nacheinander? Sonst
   * sind es verschachtelte Gruppen mit Befehlen, so entscheidet es auch bash.
   */
  private istRechenausdruck(ab: number): boolean {
    let offen = 2;
    for (let i = ab; i < this.src.length; i += 1) {
      this.vorschau -= 1;
      if (this.vorschau < 0) return false;
      const ch = this.src[i];
      if (ch === '\\') i += 1;
      else if (ch === '(') offen += 1;
      else if (ch === ')') {
        offen -= 1;
        if (offen === 1) return this.src[i + 1] === ')';
      }
    }
    return false;
  }

  private rechenausdruck(
    auf: string,
    zu: string,
    offen: number,
    nested: ShellCommand[],
    tiefe: number,
    scope: number,
  ): void {
    while (this.pos < this.src.length) {
      const ch = this.src[this.pos];
      this.stueck(nested, tiefe, scope);
      if (ch === auf) offen += 1;
      else if (ch === zu && --offen === 0) return;
    }
    this.state.truncated = true;
  }
}

/** Liest `source` und liefert die Befehle der obersten Ebene mit ihren inneren. */
export function parseShell(
  source: string,
  state: ParseState,
  tiefe: number,
  scope: number,
  parentScope: number,
): ShellCommand[] {
  return new Leser(source, state).liste(false, tiefe, scope, parentScope);
}
