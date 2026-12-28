/**
 * Muster, die ein Geheimnis an seinem Namen oder an der Befehlszeile erkennen.
 *
 * Der Kopf (`password=`, `--token `, `mysql … -p`) wird zuerst gesucht und
 * geprüft, der Wert erst danach gelesen. So bleibt auch ein Geheimnis sichtbar für
 * die Suche, das in einem harmlosen Wert steckt (`bash -c "app --password …"`),
 * und lange Texte werden nur einmal durchlaufen.
 */

import {
  istGeheimerWert,
  istGeheimnisName,
  istKeinWert,
  istPasswortName,
} from './geheimnis-namen.js';
import type { SecretPattern } from './patterns.js';

/** Enthält der Wert eine Ziffer oder ein Sonderzeichen, wie es Passwörter tun? */
function siehtNachPasswortAus(wert: string): boolean {
  return wert.length >= 4 && (/[0-9]/.test(wert) || /[!@#$%^*+~](?=.)/.test(wert));
}

/** Quelltext statt eines Werts: `token=lese(`, `token={token}`, `secret=liste[0]`. */
function istAusdruck(wert: string, danach: string): boolean {
  return (
    (danach === '(' && /^[A-Za-z_$][\w.$[\]?!]*$/.test(wert)) ||
    (danach === '}' && /^\{[\w.$[\]]+$/.test(wert)) ||
    /^[A-Za-z_$][\w.$]*\[\d+\]$/.test(wert)
  );
}

/** Datentypen und Angaben, die in Vorlagen und Schnittstellen hinter dem Namen stehen. */
const DATENTYP =
  /^(?:str(?:ing)?|text|varchar|char|bytes?|int(?:eger)?|number|float|bool(?:ean)?|any|unknown|never|object|uuid|date|required|optional|hidden|disabled|enabled|read|write|inherit)$/i;

/** Name eines eigenen Typs (`SecretStr`). */
const TYPNAME = /^[A-Z][a-z]+(?:[A-Z][a-z]*)+$/;

/**
 * Steht `name: wert` allein in der Zeile, wie in YAML-Dateien? Dann ist auch ein
 * schlichtes Wort der Wert und kein Teil eines Satzes.
 */
function istEigeneZeile({ input, index, 0: kopf }: RegExpExecArray, wert: string): boolean {
  const davor = input.slice(Math.max(0, index - 80), index);
  const ende = index + kopf.length + wert.length;
  return (
    /(?:^|\n)[ \t]*(?:- )?["']?$/.test(davor) &&
    /^[ \t]*(?:#[^\n]*)?(?:\r?\n|$)/.test(input.slice(ende, ende + 200))
  );
}

/** Reicht der Quelltext nur eine Variable gleichen Namens weiter (`password=self.password`)? */
function istGleichnamig(name: string, wert: string): boolean {
  return wert === name || wert.endsWith(`.${name}`);
}

/** Hat ein eigenes Muster, weil vor dem Wert das Verfahren steht (`Bearer …`). */
const KOPFZEILE = /authorization$/i;

/** Beschriftung eines Eingabefelds (`password: "Passwort"`). */
const BESCHRIFTUNG = /^(?:Password|Passwort|Kennwort|Token|Secret|API[- ]?(?:Key|Schlüssel))$/;

/** Prüfung für `name=wert` und `name: wert` ohne Anführungszeichen. */
function istOffeneZuweisung(kopf: RegExpExecArray, wert: string, danach: string): boolean {
  const [, name = '', luecke = ''] = kopf;
  const trenner = luecke.trim();
  if (!istGeheimerWert(name, wert, true) || istAusdruck(wert, danach)) return false;
  if (luecke === '=' || luecke === ':-') return !istGleichnamig(name, wert);
  // Mit Leerzeichen oder Doppelpunkt kann auch Fließtext oder ein Datentyp folgen.
  const nurZahl = /^[0-9_.,:%]+$/.test(wert);
  if (siehtNachPasswortAus(wert)) return !nurZahl || istPasswortName(name);
  return (
    trenner === ':' &&
    wert.length >= 4 &&
    !DATENTYP.test(wert) &&
    !TYPNAME.test(wert) &&
    !BESCHRIFTUNG.test(wert) &&
    !istGleichnamig(name, wert) &&
    istEigeneZeile(kopf, wert)
  );
}

/** Liest einen angeführten Wert bis zum passenden Ende, auch über Escapes hinweg. */
const ANGEFUEHRT: Readonly<Record<string, RegExp>> = {
  '"': /(?:((?:\\.|[^"\\\n])+)|([^"\n]+))(?:"|$)/y,
  "'": /(?:((?:\\.|[^'\\\n])+)|([^'\n]+))(?:'|$)/y,
  '`': /((?:\\.|[^`\\\n])+)(?:`|$)/y,
  '\\"': /((?:(?!\\")(?:\\.|[^\\\n]))+)(?:\\"|$)/y,
  "\\'": /((?:(?!\\')(?:\\.|[^\\\n]))+)(?:\\'|$)/y,
};

/** Typografisch angeführt, wie in Fließtext: nur ein einzelnes Wort. */
const TYPOGRAFISCH = /([^\s„“”»«‚‘’]+)(?=[“”»«‘’])/y;

/**
 * Offener Wert bis zum nächsten Trenner. Klammern und Kommas gehören nur dazu, wenn
 * der Wert danach weitergeht; vor `,name=` beginnt die nächste Angabe.
 */
const OFFENER_WERT =
  /((?:\[[\w:.-]*\]|\$\{\w+:?\?[^{}\n]*\}|\$\{(?:[^\s{}]|\$\{[^\s{}]*\})*\}|\$?\{\{[^{}\n]*\}\}|\\[^nrt\s]|[^\s;&|<>()"'`{}\],\\]|[{}\],](?![\w.-]+=)(?=[^\s;&|<>()"'`{}\],\\]))+)/y;

/** Ein Shell-Wort: angeführt oder bis zum nächsten Trenner. */
const SHELL_WORT = '(?:"([^"\\n]+)"|\'([^\'\\n]+)\'|((?:\\\\.|[^\\s;&|<>()`"\'\\\\])+))';
const SHELL_WERT = new RegExp(SHELL_WORT, 'y');

/** In einfachen Anführungszeichen setzt die Shell keine Variablen ein. */
function istLeeresShellWort(wert: string, danach: string): boolean {
  return istKeinWert(wert, danach !== "'");
}

/** So weit wird der Befehl vor einer Option zurückverfolgt. */
const BEFEHL_RUECKBLICK = 400;

/** Der Teil des einfachen Shell-Befehls, der vor dem Treffer steht. */
function befehlDavor(kopf: RegExpExecArray): string {
  const davor = kopf.input
    .slice(Math.max(0, kopf.index - BEFEHL_RUECKBLICK), kopf.index)
    .replaceAll('\\\n', '  ');
  return davor.slice(Math.max(...[...'\n;|&('].map((z) => davor.lastIndexOf(z))) + 1);
}

const ANMELDUNG = /\b(?:docker|podman|nerdctl|buildah|skopeo|helm|oc|az|cf)\b.*\blogin\b/;

/** Einbuchstabige Optionen, hinter denen bei diesen Programmen ein Passwort steht. */
const KURZOPTIONEN: readonly {
  readonly option: string;
  /** Der Wert hängt direkt an der Option (`-pgeheim`). */
  readonly angehaengt: boolean;
  readonly befehl: RegExp;
}[] = [
  { option: 'p', angehaengt: true, befehl: /\b(?:mysql\w*|mariadb[\w-]*|7z\w*|rar|unrar)\b/ },
  { option: 'p', angehaengt: false, befehl: /\b(?:sshpass|security)\b/ },
  { option: 'p', angehaengt: true, befehl: /\bsshpass\b/ },
  { option: 'p', angehaengt: false, befehl: ANMELDUNG },
  { option: 'P', angehaengt: false, befehl: /\b(?:zip|unzip|sqlcmd|bcp)\b/ },
  { option: 'a', angehaengt: false, befehl: /\bredis-cli\b/ },
  { option: 'w', angehaengt: false, befehl: /\b(?:ldap\w+|security)\b/ },
  { option: 'k', angehaengt: false, befehl: /\bopenssl\b/ },
];

function istPasswortKurzoption(kopf: RegExpExecArray): boolean {
  const [, option, luecke] = kopf;
  const passend = KURZOPTIONEN.filter(
    (eintrag) => eintrag.option === option && eintrag.angehaengt === (luecke === ''),
  );
  if (passend.length === 0) return false;
  const befehl = befehlDavor(kopf);
  return passend.some((eintrag) => eintrag.befehl.test(befehl));
}

/** Lange Optionen, die nur in einer Befehlszeile für ein Passwort stehen. */
const KURZE_OPTIONSNAMEN: ReadonlySet<string> = new Set(['pass', 'pw']);

/** Optionen, mit denen ein Befehl ein Passwort über die Eingabe liest. */
const EINGABEOPTION = /[ \t]--(?:password-stdin|with-token|passphrase-fd)(?![\w-])/;
const SUDO_EINGABE = /[ \t](?:-[A-Za-z]{0,8}S[A-Za-z]{0,8}|--stdin)(?![\w-])/;

function liestPasswort(befehl: string): boolean {
  return (
    EINGABEOPTION.test(befehl) ||
    (/\bsudo\b/.test(befehl) && SUDO_EINGABE.test(befehl)) ||
    /\bchpasswd\b|\bpasswd[ \t]+--stdin\b/.test(befehl)
  );
}

/** Der einfache Befehl hinter einem Treffer, bis zum nächsten Trenner. */
function befehlDanach(kopf: RegExpExecArray): string {
  const ab = kopf.index + kopf[0].length;
  return / *[^\n;|&]*/.exec(kopf.input.slice(ab, ab + BEFEHL_RUECKBLICK))?.[0] ?? '';
}

const NAME = '(?<![A-Za-z0-9_]|[A-Za-z0-9_]-)([A-Za-z_][A-Za-z0-9_-]{0,127})';

/** Reihenfolge = Priorität, siehe `SECRET_PATTERNS`. */
export const NAMENSMUSTER: readonly SecretPattern[] = [
  {
    id: 'sensitive-assignment-quoted',
    name: 'Angeführte Zuweisung an sensiblen Namen',
    // `\\?` deckt JSON in Shell-Befehlen ab (`{\"password\":\"…\"}`).
    regex: new RegExp(
      `${NAME}(?:\\\\?["'])?[ \\t]*(?::=|=>|:|=)[ \\t]*(\\\\?["'\`]|[„“”»«‚‘])`,
      'g',
    ),
    severity: 'high',
    value: {
      when: ([, name = '']) => istGeheimnisName(name) && !KOPFZEILE.test(name),
      regex: (kopf) => ANGEFUEHRT[kopf[2] ?? ''] ?? TYPOGRAFISCH,
    },
    validate: (candidate, { kopf }) =>
      !BESCHRIFTUNG.test(candidate) &&
      // In Fließtext schließt das Zeichen eine Codestelle: `password=`, dann …
      !(kopf[2] === '`' && /^[\s).,;:]/.test(candidate)) &&
      istGeheimerWert(kopf[1] ?? '', candidate, kopf[2]?.endsWith("'") !== true),
    beschreibung:
      'Zuweisung eines Geheimnisses an einen sensiblen Namen (auch mit Zusatz wie DB_PASSWORD) mit ANGEFÜHRTEM Wert (password="…", "token": "…"). Der Wert wird unabhängig von Länge und Zufallsgehalt ersetzt. Verweise auf Variablen bleiben stehen.',
  },
  {
    id: 'sensitive-assignment',
    name: 'Offene Zuweisung an sensiblen Namen',
    // `name=wert` ohne Leerzeichen gilt immer (Shell, URL-Parameter, INI,
    // Verbindungsangaben). Bei `name: wert` und `name = wert` muss der Wert nach
    // einem Passwort aussehen, sonst träfe es Fließtext und Datentypen. `:-`
    // steht in der Shell vor einem Ersatzwert (`${DB_PASSWORD:-wert}`).
    regex: new RegExp(
      `${NAME}(?:\\\\?["'])?([ \\t]*(?::=|=>|:-|:(?![:/?+])|=(?![=~>]))[ \\t]*)(?!\\\\?["'\`]|[„“”»«‚‘])`,
      'g',
    ),
    severity: 'high',
    value: { when: (kopf) => istGeheimnisName(kopf[1] ?? ''), regex: OFFENER_WERT },
    validate: (candidate, { kopf, danach }) => istOffeneZuweisung(kopf, candidate, danach),
    beschreibung:
      'Zuweisung eines Geheimnisses ohne Anführungszeichen (password=…, ?token=…, api-key: …). Der Wert wird unabhängig vom Zufallsgehalt ersetzt; hinter einem Doppelpunkt nur, wenn er eine Ziffer oder ein Sonderzeichen enthält oder die Angabe allein in der Zeile steht.',
  },
  {
    id: 'name-value-pair',
    name: 'Geheimnis als Name-Wert-Paar',
    regex:
      /(?<![A-Za-z0-9_])name\\?["']?[ \t]*:[ \t]*\\?["']?([A-Za-z_][A-Za-z0-9_.-]{0,127})\\?["']?[ \t]*,?[ \t]*(?:\r?\n[ \t]*)?\\?["']?value\\?["']?[ \t]*:[ \t]*(\\?["']?)/g,
    severity: 'high',
    value: {
      when: (kopf) => istGeheimnisName(kopf[1] ?? ''),
      regex: (kopf) => ANGEFUEHRT[kopf[2] ?? ''] ?? OFFENER_WERT,
    },
    validate: (candidate, { kopf }) => istGeheimerWert(kopf[1] ?? '', candidate),
    beschreibung:
      'Paar aus sensiblem Namen und Wert, wie es Container- und Cloud-Vorlagen verwenden (name: DB_PASSWORD, value: …). Nur der Wert wird ersetzt.',
  },
  {
    id: 'cli-option',
    name: 'Geheimnis hinter einer Option',
    // Auch als Liste geschrieben: `["--password", "…"]`.
    regex:
      /(?:(?<![A-Za-z0-9_-])--|(?<=^|[\s"'])-)([A-Za-z][A-Za-z0-9_-]{1,63})(?:(?:[ \t]|\\\n)+|["'][ \t]*,[ \t]*(?=["']))(?!-)/g,
    severity: 'high',
    value: {
      when: ([, name = '']) => KURZE_OPTIONSNAMEN.has(name) || istGeheimnisName(name),
      regex: SHELL_WERT,
    },
    validate: (candidate, { kopf: [, name = ''], danach }) =>
      KURZE_OPTIONSNAMEN.has(name)
        ? !istLeeresShellWort(candidate, danach)
        : istGeheimerWert(name, candidate, danach !== "'") &&
          // `docker build --secret id=npm,src=…` nennt eine Datei, kein Geheimnis.
          !/^(?:id|type|source|src|name)=/.test(candidate),
    beschreibung:
      'Geheimnis hinter einer sprechenden Option (--password …, --db-password …, --token …). Nur der Wert wird ersetzt, der Befehl bleibt lesbar.',
  },
  {
    id: 'cli-short-option',
    name: 'Passwort hinter einer Kurzoption',
    regex: /(?<![A-Za-z0-9_-])-([pPawk])([ \t]*)(?!-)/g,
    severity: 'high',
    value: { when: istPasswortKurzoption, regex: SHELL_WERT },
    validate: (candidate, { danach }) => !istLeeresShellWort(candidate, danach),
    beschreibung:
      'Passwort hinter einer Kurzoption, deren Bedeutung vom Programm abhängt (mysql -p…, sshpass -p …, docker login -p …, redis-cli -a …). Bei anderen Programmen bleibt der Wert stehen.',
  },
  {
    id: 'cli-user-password',
    name: 'Benutzer und Passwort in einer Befehlszeile',
    regex: /(?<![A-Za-z0-9_-])(?:-[A-Za-z]{0,8}[uU]|--user|--proxy-user)[ \t=]*(?!-)/g,
    severity: 'high',
    value: {
      when: (kopf) => /\b(?:curl|wget|xh)\b/.test(befehlDavor(kopf)),
      regex: /(?:"[^":\n]*:([^"\n]+)"|'[^':\n]*:([^'\n]+)'|[^\s:;&|]*:["']?([^\s"'`;&|<>()]+))/y,
    },
    validate: (candidate, { danach }) => !istLeeresShellWort(candidate, danach),
    beschreibung:
      'Passwort hinter dem Benutzernamen in curl -u name:passwort. Nur das Passwort wird ersetzt.',
  },
  {
    id: 'cli-stdin-password',
    name: 'Passwort über die Eingabe eines Befehls',
    regex: new RegExp(
      [
        // openssl … -passin pass:wert
        `(?<![A-Za-z0-9_-])-pass(?:in|out)?[ =]["']?pass:([^\\s"';&|]+)`,
        // echo wert | sudo -S
        `(?<![A-Za-z0-9_-])(?:echo|printf)[ \\t]+(?:-[neE]+[ \\t]+|["']?%s(?:\\\\n)?["']?[ \\t]+)*${SHELL_WORT}[ \\t]*\\|`,
        // sudo -S … <<< wert
        `(?<!<)<<<[ \\t]*${SHELL_WORT}`,
      ].join('|'),
      'g',
    ),
    severity: 'high',
    valueGroup: [1, 2, 3, 4, 5, 6, 7],
    validate: (candidate, { kopf }) => {
      const einfach = kopf[3] !== undefined || kopf[6] !== undefined;
      if (istKeinWert(candidate, !einfach)) return false;
      if (kopf[1] !== undefined) return true;
      return liestPasswort(kopf[0].startsWith('<<<') ? befehlDavor(kopf) : befehlDanach(kopf));
    },
    beschreibung:
      'Passwort, das ein Befehl über die Eingabe erhält (echo … | sudo -S, … | docker login --password-stdin, -passin pass:…). Nur der Wert wird ersetzt.',
  },
  {
    id: 'auth-header',
    name: 'Anmeldung im Kopf einer Anfrage',
    regex:
      /(?<![A-Za-z0-9])authorization(?:\\?["'])?[ \t]*[:=,][ \t]*(\\?["'`])?(?:(Basic|Bearer|Token|Digest|Negotiate|ApiKey)[ \t]+)?/gi,
    severity: 'high',
    value: { regex: /([^\s"'`,;\\<>()]+)/y },
    validate: (candidate, { kopf: [, zeichen, verfahren], danach }) =>
      !istKeinWert(candidate, true) &&
      !istAusdruck(candidate, danach) &&
      // Ohne Verfahren muss der Wert angeführt sein oder nach einem Passwort aussehen.
      (verfahren !== undefined ||
        (zeichen !== undefined && zeichen.endsWith(danach)) ||
        siehtNachPasswortAus(candidate)),
    beschreibung:
      'Wert der Kopfzeile Authorization. Das Verfahren (Basic, Bearer) bleibt sichtbar.',
  },
  {
    id: 'secret-header',
    name: 'Kopfzeile mit sensiblem Namen',
    regex: /\\?["']([A-Za-z][A-Za-z0-9-]{1,63}):[ \t]*/g,
    severity: 'high',
    value: {
      when: ([, name = '']) =>
        (name.includes('-') || /^apikey$/i.test(name)) && istGeheimnisName(name),
      regex: /([^"'\\\n]+)/y,
    },
    validate: (candidate, { kopf, danach }) =>
      istGeheimerWert(kopf[1] ?? '', candidate, danach !== "'"),
    beschreibung:
      'Angeführte Kopfzeile einer Anfrage mit sensiblem Namen (X-Api-Key: …, X-Auth-Token: …).',
  },
  {
    id: 'password-in-text',
    name: 'Passwort im Fließtext',
    regex:
      /(?<![A-Za-z0-9_])(?:password|passwort|kennwort|passphrase|passcode)["'“”„»«`]?[ \t]+(?:ist|lautet|heißt|war|is|was)[ \t]*:?[ \t]*(["'“”„»«`]?)/gi,
    severity: 'medium',
    value: { regex: /([^\s"'“”„»«`]+)/y },
    validate: (candidate, { kopf, danach }) => {
      const angefuehrt = kopf[1] !== '' && /["'“”„»«`]/.test(danach);
      return angefuehrt || (candidate.length >= 4 && /[0-9]/.test(candidate));
    },
    beschreibung:
      'Passwort in einem Satz („das Passwort ist …“). Ersetzt wird der Wert, wenn er in Anführungszeichen steht oder eine Ziffer enthält.',
  },
];
