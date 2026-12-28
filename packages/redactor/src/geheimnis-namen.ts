/**
 * Namen, hinter denen ein Geheimnis steht (`DB_PASSWORD`, `apiKey`, `--token`).
 *
 * Ein solcher Name genügt, um den Wert zu ersetzen, auch wenn der Wert kurz oder
 * einfach ist. Maßgeblich ist das Ende des Namens: `access_token` trägt ein
 * Geheimnis, `token_type` und `password_hint` tragen keines.
 */

import { wirktZufaellig } from './zufall.js';

/** Namensenden, die für ein Passwort stehen. */
const PASSWORT_WORT = /(?:password|passwd|passwort|kennwort|passphrase|passcode)$/;

/** Kurze Passwortnamen. Sie zählen nur mit einem Zusatz davor (`DB_PASS`, `mysql_pw`). */
const PASSWORT_KURZ: ReadonlySet<string> = new Set(['pass', 'pw']);

/** Weitere Passwortnamen bekannter Programme und Verbindungsangaben (`Uid=…;Pwd=…`). */
const PASSWORT_FEST: ReadonlySet<string> = new Set(['pwd', 'sshpass', 'storepass', 'keypass']);

/** Namensenden für andere Geheimnisse, auch zusammengeschrieben (`clientsecret`). */
const GEHEIMNIS_WORT =
  /(?:secret|apikey|authtoken|accesstoken|refreshtoken|secretkey|privatekey|accesskey)$/;

/** Einzelwörter, die nur als letzter Namensteil zählen. */
const GEHEIMNIS_TEIL: ReadonlySet<string> = new Set(['token', 'credential', 'authorization']);

/** Vor `key`: macht aus einem Schlüsselnamen ein Geheimnis (`primary_key` ist keines). */
const SCHLUESSEL_ART: ReadonlySet<string> = new Set([
  'access',
  'account',
  'admin',
  'api',
  'auth',
  'client',
  'decryption',
  'encryption',
  'license',
  'master',
  'private',
  'role',
  'secret',
  'service',
  'session',
  'shared',
  'signing',
  'ssh',
  'webhook',
]);

/** Mehrzahl: Behälter, in denen jeder Eintrag ein Geheimnis ist. */
const BEHAELTER: ReadonlySet<string> = new Set([
  'secret',
  'secrets',
  'password',
  'passwords',
  'passwörter',
  'kennwörter',
  'credential',
  'credentials',
]);

/** Einträge eines Behälters, die das Geheimnis nur beschreiben. */
const BESCHREIBUNG: ReadonlySet<string> = new Set([
  'created',
  'description',
  'email',
  'host',
  'id',
  'key',
  'label',
  'mode',
  'name',
  'path',
  'port',
  'provider',
  'region',
  'scope',
  'source',
  'status',
  'target',
  'type',
  'updated',
  'url',
  'user',
  'username',
  'version',
]);

/**
 * Zerlegt einen Namen an Trennzeichen und Binnengroßschreibung in kleingeschriebene
 * Teile. Vollbreite Zeichen werden vorher auf ihre Grundform gebracht, eine Ziffer
 * am Ende (`PASSWORD2`, `token_1`) fällt weg.
 */
export function namensteile(name: string): string[] {
  const teile = name
    .normalize('NFKC')
    .split(/[^\p{L}\p{N}]+/u)
    .flatMap((teil) => teil.split(/(?<=[a-z0-9])(?=[A-Z])/))
    .map((teil) => teil.toLowerCase().replace(/[0-9]+$/, ''));
  return teile.filter((teil) => teil.length > 0);
}

/** Steht hinter dem Namen ein Passwort? */
export function istPasswortName(name: string): boolean {
  const teile = namensteile(name);
  const letzter = teile.at(-1);
  if (letzter === undefined || teile[0] === 'no') return false;
  if (PASSWORT_WORT.test(letzter) || PASSWORT_FEST.has(letzter)) return true;
  return teile.length > 1 && PASSWORT_KURZ.has(letzter);
}

/** Steht hinter dem Namen ein Passwort, ein Token oder ein geheimer Schlüssel? */
export function istGeheimnisName(name: string): boolean {
  if (istPasswortName(name)) return true;
  const teile = namensteile(name);
  const letzter = teile.at(-1);
  if (letzter === undefined || teile[0] === 'no') return false;
  if (GEHEIMNIS_TEIL.has(letzter) || GEHEIMNIS_WORT.test(letzter)) return true;
  return letzter === 'key' && SCHLUESSEL_ART.has(teile.at(-2) ?? '');
}

/** Bezeichnet der Name einen Behälter voller Geheimnisse (`secrets`, `credentials`)? */
export function istGeheimnisBehaelter(name: string): boolean {
  return BEHAELTER.has(namensteile(name).at(-1) ?? '');
}

/** Beschreibt der Eintrag eines Behälters das Geheimnis nur (`name`, `username`)? */
export function istBeschreibung(name: string): boolean {
  return BESCHREIBUNG.has(namensteile(name).at(-1) ?? '');
}

/** Namen, die eine Angabe über das Geheimnis tragen (`KEY_FILE`, `TOKEN_URL`, `PASSWORD_LENGTH`). */
const ANGABE =
  /_(?:FILE|PATH|DIR|REF|REFERENCE|URL|URI|HOST|NAME|ID|TYPE|LENGTH|COUNT|TTL|EXPIRY)$/;

/**
 * Muss der Wert dieser Umgebungsvariable ersetzt werden? Der Name enthält bereits
 * ein sensibles Wort; hier fallen nur Verweise, Dateien und bloße Angaben heraus.
 */
export function istGeheimeVariable(name: string, wert: string, shell: boolean): boolean {
  if (istKeinWert(wert, shell)) return false;
  if (istPasswortName(name)) return true;
  if (istDateiverweis(wert)) return false;
  if (istGeheimnisName(name)) return true;
  return !/^[0-9]{1,4}$/.test(wert) && (!ANGABE.test(name) || wirktZufaellig(wert));
}

/** Name einer Umgebungsvariable, etwa in einer Liste von Geheimnissen. */
export function istVariablenname(wert: string): boolean {
  return /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(wert);
}

const LEERWERT = /^(?:null|none|nil|undefined|true|false|yes|no|on|off)$/i;

/** Schon unkenntlich gemacht oder als Lücke gekennzeichnet: `***`, `<token>`, `…`, `%s`. */
const LUECKE = /^(?:[*•.…xX_+?-]+|<[^<>]*>|\[[^[\]]*\]|%[a-z@])$/;

/** Vorlagen und Quelltext setzen den Wert erst später ein: `${name}`, `{{ name }}`, `process.env.X`. */
const EINSETZUNG =
  /^(?:\$\{[\w.$()[\]?! ]*\}|\$?\{\{[^{}]*\}\}|\{[\w.$[\]]+\}|%\w+%|(?:process\.env|import\.meta\.env|os\.environ|env|secrets|vars)\.\w+|env\(\w+\))$/;

/** Shell-Variable mit Ersatz (`${NAME:-ersatz}`) oder Fehlermeldung (`${NAME:?meldung}`). */
const MIT_ERSATZ = /^\$\{\w+(:?[-=+?])(.*)\}$/s;

/** Befehl oder Ausdruck, der erst beim Ausführen einen Wert liefert (`$(cat datei)`). */
const AUSFUEHRUNG = /^\$(?:\(|\{[^}]*$)/;

/** Shell-Variable ohne Klammern. `$` allein bleibt von `$(befehl)` übrig. */
const SHELL_VARIABLE = /^\$[A-Za-z_]?\w*$/;

/**
 * Steht an der Stelle des Geheimnisses nur ein Verweis oder gar kein Wert? Dann
 * bleibt der Text stehen: Die Akte zeigt so, dass der Agent eine Variable benutzt
 * hat und kein Geheimnis im Klartext. Ein Ersatzwert in der Variablen zählt als Wert.
 */
export function istKeinWert(wert: string, shell = false): boolean {
  const kern = wert.trim();
  const [, zeichen, ersatz = ''] = MIT_ERSATZ.exec(kern) ?? [];
  if (zeichen !== undefined) return zeichen.endsWith('?') || istKeinWert(ersatz, shell);
  return (
    kern.length === 0 ||
    LEERWERT.test(kern) ||
    LUECKE.test(kern) ||
    EINSETZUNG.test(kern) ||
    AUSFUEHRUNG.test(kern) ||
    (shell && SHELL_VARIABLE.test(kern))
  );
}

/** Pfad zu einer Schlüsseldatei (`/etc/ssl/key.pem`, `~/.ssh/id`) statt eines Schlüssels. */
export function istDateiverweis(wert: string): boolean {
  return /^(?:~?\/|\.{1,2}\/|[A-Za-z]:\\|file:|\$\{?\w+\}?\/)/.test(wert) && !wirktZufaellig(wert);
}

/**
 * Muss der Wert hinter diesem Namen ersetzt werden? Ein Dateipfad bleibt nur
 * hinter Schlüssel- und Tokennamen stehen, hinter `password` ist er selbst das
 * Passwort. `pwd` steht oft für das Arbeitsverzeichnis.
 */
export function istGeheimerWert(name: string, wert: string, shell = false): boolean {
  if (!istGeheimnisName(name) || istKeinWert(wert, shell)) return false;
  const mitPfad = !istPasswortName(name) || namensteile(name).at(-1) === 'pwd';
  return !(mitPfad && istDateiverweis(wert));
}
