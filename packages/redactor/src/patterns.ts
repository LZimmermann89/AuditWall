/**
 * Secret-Pattern-Bibliothek von AuditWall.
 *
 * Jedes Muster beschreibt eine Klasse von Geheimnissen, die vor der
 * Speicherung aus Inhalten entfernt werden. Die Bibliothek ist
 * konservativ aufgebaut: lieber ein knapper, präziser Treffer als
 * flächige Fehlalarme — und dokumentiert, dass es keine
 * 100%-Erkennungsgarantie geben kann (siehe docs/REDAKTION.md).
 *
 * Wichtig: Kein Muster gibt jemals den gefundenen Rohwert weiter.
 * Die Redaktions-Engine (redact.ts) ersetzt Treffer ausschließlich durch
 * Platzhalter der Form `[REDACTED:<pattern-id>]`.
 */

import { istGeheimeVariable, istKeinWert } from './geheimnis-namen.js';
import { wirktZufaellig } from './zufall.js';
import { NAMENSMUSTER } from './zuweisungen.js';

/**
 * Schweregrad eines Secret-Funds. Englische Werte, konsistent zu
 * `risk.level` im Event-Schema 0.1.0.
 */
export type SecretSeverity = 'low' | 'medium' | 'high' | 'critical';

/** Umgebung eines Kandidaten für die inhaltliche Prüfung. */
export interface SecretMatch {
  /** Treffer von {@link SecretPattern.regex}. */
  readonly kopf: RegExpExecArray;
  /** Zeichen direkt hinter dem Wert, am Textende leer. */
  readonly danach: string;
}

/** Ein einzelnes Secret-Muster der Bibliothek. */
export interface SecretPattern {
  /** Stabile, kleingeschriebene Muster-ID (erscheint im Platzhalter). */
  readonly id: string;
  /** Menschenlesbarer Name (deutsch). */
  readonly name: string;
  /** Erkennungs-Regex. Wird von der Engine stets mit `g`- und `d`-Flag ausgeführt. */
  readonly regex: RegExp;
  /** Schweregrad des Funds. */
  readonly severity: SecretSeverity;
  /** Deutsche Beschreibung, was das Muster erkennt (nie den Fund selbst). */
  readonly beschreibung: string;
  /**
   * Optional: 1-basierter Index der Capture-Gruppe, die den eigentlichen
   * Geheimniswert enthält. Ist er gesetzt, wird nur dieser Teil des
   * Treffers ersetzt (z. B. bleibt bei `DB_PASSWORD=…` der Variablenname
   * sichtbar, der Wert wird redigiert). Bei mehreren Schreibweisen steht hier
   * eine Liste; es zählt die erste Gruppe, die am Treffer beteiligt ist.
   */
  readonly valueGroup?: number | readonly number[];
  /**
   * Optional: Der Wert wird getrennt vom Kopf gelesen. `regex` findet dann nur
   * den Kopf (`password=`), `when` prüft ihn, und erst dann liest der Ausdruck
   * hinter dem Kopf den Wert (Flag `y`, erste beteiligte Gruppe).
   */
  readonly value?: {
    readonly when?: (kopf: RegExpExecArray) => boolean;
    readonly regex: RegExp | ((kopf: RegExpExecArray) => RegExp);
  };
  /**
   * Optional: zusätzliche inhaltliche Prüfung des Kandidaten (z. B.
   * Zufallsgehalt), um Fehlalarme zu vermeiden. Rückgabe `false` verwirft den
   * Treffer.
   */
  readonly validate?: (candidate: string, treffer: SecretMatch) => boolean;
}

/** Mindestlänge für den generischen High-Entropy-Detektor. */
export const HIGH_ENTROPY_MIN_LENGTH = 20;

/** Entropie-Schwelle (Bit/Zeichen) für den generischen High-Entropy-Detektor. */
export const HIGH_ENTROPY_THRESHOLD = 4.0;

/**
 * Entropie-Schwelle für Werte in expliziten Schlüssel-Zuweisungen
 * (`api_key=…`, `token=…`). Niedriger als die generische Schwelle, weil der
 * Zuweisungs-Kontext bereits ein starkes Signal ist.
 */
export const ASSIGNMENT_ENTROPY_THRESHOLD = 3.5;

/**
 * Shannon-Entropie eines Strings in Bit pro Zeichen.
 * Leerer String → 0.
 */
export function shannonEntropy(input: string): number {
  const chars = Array.from(input);
  if (chars.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of chars) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / chars.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * E-Mail-Adressen-Form (Ausnahme des `high-entropy-symbol`-Detektors):
 * `local@domain.tld` ist der mit Abstand häufigste legitime `@`-Token in
 * Tool-Output und Prompts und wird nicht als Passwort-Kandidat behandelt.
 */
const EMAIL_LIKE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$/;

const HEX_HASH = /^[0-9a-f]{32,}$/i;
const ULID_LIKE = /^(?:evt_)?[0-9A-HJKMNP-TV-Z]{26}$/;
const UUID_LIKE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PATH_PREFIX = /^(?:~?\/|\.{1,2}\/)/;
const PATH_CHARS_ONLY = /^[A-Za-z0-9_./-]+$/;

/** Datei-Extension am Ende des letzten Segments (z. B. `.ts`, `.json`, `.tar`). */
const PATH_FILE_EXTENSION = /\.[A-Za-z][A-Za-z0-9]{0,9}$/;

/** Längste plausible Länge eines einzelnen Verzeichnis-/Dateinamen-Segments. */
const PATH_SEGMENT_MAX_LENGTH = 20;

/**
 * Entropie-Obergrenze für die Pfad-Ausnahme OHNE echtes Pfad-Signal:
 * Reale relative Pfade (`packages/redactor/src/testing`) liegen deutlich
 * unter 4,3 Bit/Zeichen; base64-artige Secrets mit `/` (z. B. der kanonische
 * AWS Secret Access Key, Entropie ≈ 4,66) liegen darüber und dürfen NIE als
 * Pfad durchgewinkt werden (Redaction by default).
 */
export const PATH_ENTROPY_OVERRIDE = 4.3;

/**
 * Sieht der Kandidat wie ein Dateipfad aus? Die Ausnahme verlangt ein
 * ECHTES Pfad-Signal:
 *
 * - führendes `/`, `./`, `../` oder `~/`, ODER
 * - mindestens 2 Slashes, nur Pfadzeichen, alle Segmente kürzer als
 *   {@link PATH_SEGMENT_MAX_LENGTH} Zeichen UND zusätzlich eine
 *   Datei-Extension am Ende ODER moderate Gesamt-Entropie
 *   (≤ {@link PATH_ENTROPY_OVERRIDE}).
 *
 * „Alle Segmente kurz" allein reicht NICHT: Der kanonische AWS
 * Secret Access Key (`wJalr…/K7MDENG/…KEY`) besteht aus drei kurzen
 * Segmenten, hat aber Entropie ≈ 4,66 — genau solche base64-Geheimnisse
 * mit `/` dürfen die Pfad-Ausnahme nicht abschalten.
 */
export function isLikelyPathToken(token: string): boolean {
  if (PATH_PREFIX.test(token)) {
    return true;
  }
  const segmente = token.split('/');
  if (segmente.length - 1 >= 2 && PATH_CHARS_ONLY.test(token)) {
    if (!segmente.every((segment) => segment.length < PATH_SEGMENT_MAX_LENGTH)) {
      return false;
    }
    return PATH_FILE_EXTENSION.test(token) || shannonEntropy(token) <= PATH_ENTROPY_OVERRIDE;
  }
  return false;
}

/**
 * Negativliste des KONTEXTFREIEN High-Entropy-Detektors (konservativ,
 * um Fehlalarme zu vermeiden):
 *
 * - Hex-Hashes (MD5/SHA-1/SHA-256/SHA-512), wie sie in der Hash-Kette
 *   (`hash-chain.jsonl`, Präfix `sha256:`) massenhaft vorkommen
 * - ULIDs bzw. Event-IDs (`evt_` + 26 Zeichen Crockford-Base32)
 * - UUIDs
 * - Dateipfade (siehe {@link isLikelyPathToken})
 *
 * WICHTIG: In expliziten Zuweisungskontexten (`token=…`, `secret=…`) gilt
 * diese Negativliste NICHT vollständig — dort ist der Kontext Signal
 * genug, sodass z. B. 32/40-stellige Hex-API-Keys redigiert werden
 * (`generic-api-key` nutzt nur die Pfad-Ausnahme).
 *
 * Die Pfad-Ausnahme verlangt ein echtes Pfad-Signal (Präfix, Extension oder
 * moderate Entropie, siehe {@link isLikelyPathToken}): base64-artige
 * Geheimnisse mit `/` und sehr hoher Entropie (> {@link PATH_ENTROPY_OVERRIDE})
 * — etwa AWS Secret Access Keys — werden auch KONTEXTFREI redigiert.
 * Zuweisungs- und Schlüsselkontext-Muster (`aws-secret-access-key`,
 * `sensitive-key-value`) fangen die Fälle mit Kontext zusätzlich ab.
 */
export function isLikelyFalsePositiveToken(token: string): boolean {
  if (HEX_HASH.test(token)) {
    return true;
  }
  if (ULID_LIKE.test(token)) {
    return true;
  }
  if (UUID_LIKE.test(token)) {
    return true;
  }
  return isLikelyPathToken(token);
}

/**
 * Sensible Namenssegmente für den Schlüsselkontext von JSON-Objekten: Enthält ein
 * Objekt-Key irgendwo eines dieser Segmente, wird sein Wert ersetzt, sobald er
 * zufällig genug ist. Namen, die immer für ein Geheimnis stehen, führt
 * `geheimnis-namen.ts`.
 */
const SENSITIVE_KEY_SEGMENTS = new Set([
  'secret',
  'secrets',
  'password',
  'passwords',
  'passwd',
  'passwort',
  'kennwort',
  'token',
  'tokens',
  'key',
  'keys',
  'credential',
  'credentials',
]);

/**
 * Mischschrift-Erkennung (Homoglyphen-Härtung): Ein Schlüssel, der
 * lateinische Buchstaben MIT Buchstaben einer fremden Schrift mischt
 * (z. B. `pаssword` mit kyrillischem `а` U+0430), ist ein starkes Signal
 * für Homoglyph-Smuggling — legitime Schlüsselnamen sind einschriftig.
 * Lateinische Sonderbuchstaben (ä, ö, ü, ß, é, …) gehören zur
 * Latin-Schrift und lösen NICHT aus.
 */
function istMischschriftKey(key: string): boolean {
  return /\p{Script=Latin}/u.test(key) && /(?!\p{Script=Latin})\p{L}/u.test(key);
}

/**
 * Enthält der Objekt-Schlüssel ein sensibles Namenssegment?
 * Segmente werden an Nicht-Alphanumerik und camelCase-Grenzen getrennt,
 * damit `AWS_SECRET_ACCESS_KEY`, `apiKey` und `client-secret` erkannt
 * werden, `MONKEY` oder `keyword` aber nicht.
 *
 * Homoglyphen-Härtung:
 * - Der Schlüssel wird zuerst NFKC-normalisiert (Fullwidth-/Kompatibilitäts-
 *   Formen wie `ｐａｓｓｗｏｒｄ` werden auf ASCII abgebildet).
 * - Schlüssel in MISCHSCHRIFT (lateinische + fremdschriftliche Buchstaben,
 *   z. B. kyrillisches `а` in `pаssword`) werden konservativ als potenziell
 *   sensibel behandelt — der Namensabgleich ließe sich sonst mit einem
 *   einzigen Homoglyph aushebeln (Redaction by default).
 * - Dokumentierte Grenze: Ein VOLLSTÄNDIG fremdschriftlicher Schlüssel
 *   (z. B. `пароль`) wird nicht erkannt (siehe docs/REDAKTION.md).
 */
export function isSensitiveKeyName(key: string): boolean {
  const normalisiert = key.normalize('NFKC');
  if (istMischschriftKey(normalisiert)) {
    return true;
  }
  return normalisiert
    .split(/[^A-Za-z0-9]+/)
    .flatMap((teil) => teil.split(/(?<=[a-z0-9])(?=[A-Z])/))
    .some((segment) => SENSITIVE_KEY_SEGMENTS.has(segment.toLowerCase()));
}

/** Bezeichner mit Punkten dazwischen, wie beim Zugriff auf ein Objekt. */
const ZUGRIFFSKETTE = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$/;

/**
 * Luhn-Prüfsumme für 13–19-stellige Ziffernfolgen (Kreditkarten-/PAN-Check).
 */
export function luhnCheck(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  let summe = 0;
  let verdoppeln = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let ziffer = digits.charCodeAt(i) - 48;
    if (verdoppeln) {
      ziffer *= 2;
      if (ziffer > 9) {
        ziffer -= 9;
      }
    }
    summe += ziffer;
    verdoppeln = !verdoppeln;
  }
  return summe % 10 === 0;
}

/**
 * Kartennummer: gültige Prüfsumme und ein Anfang, den Kartennetze vergeben. Die
 * Prüfsumme allein erfüllt auch jeder zehnte Zeitstempel in Millisekunden.
 */
export function istKartennummer(ziffern: string): boolean {
  const anfang = {
    13: /^4/,
    14: /^3[0689]/,
    15: /^3[47]/,
    16: /^(?:[4-6]|2[2-7]|35)/,
  }[ziffern.length];
  return (anfang ?? /^(?:[456])/).test(ziffern) && luhnCheck(ziffern);
}

/**
 * Die Muster-Bibliothek. Die Reihenfolge ist die Prioritätsreihenfolge:
 * Bei überlappenden Treffern gewinnt das zuerst gelistete (spezifischere)
 * Muster; der generische High-Entropy-Detektor steht am Ende.
 */
export const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    id: 'private-key-block',
    name: 'Privater Schlüssel (PEM-Block)',
    regex:
      /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/g,
    severity: 'critical',
    beschreibung:
      'Vollständiger PEM-Block eines privaten Schlüssels (RSA, EC, OpenSSH, PKCS#8, verschlüsselt oder unverschlüsselt). Der gesamte Block inklusive BEGIN-/END-Zeilen wird ersetzt.',
  },
  {
    id: 'aws-access-key-id',
    name: 'AWS Access Key ID',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    severity: 'high',
    beschreibung:
      'AWS Access Key ID (20 Zeichen, Präfix AKIA für dauerhafte bzw. ASIA für temporäre Schlüssel).',
  },
  {
    id: 'aws-secret-access-key',
    name: 'AWS Secret Access Key (Zuweisung)',
    regex: /\baws[_-]?secret[_-]?access[_-]?key\b["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{30,})["']?/gi,
    severity: 'critical',
    valueGroup: 1,
    beschreibung:
      'Zuweisung eines AWS Secret Access Keys (z. B. AWS_SECRET_ACCESS_KEY=…). Nur der Wert wird ersetzt, der Variablenname bleibt als Metadatum erhalten.',
  },
  {
    id: 'anthropic-api-key',
    name: 'Anthropic API-Key',
    regex: /\bsk-ant-[A-Za-z0-9_-]{16,}/g,
    severity: 'critical',
    beschreibung: 'Anthropic API-Key (Präfix sk-ant-…).',
  },
  {
    id: 'openai-api-key',
    name: 'OpenAI API-Key',
    regex: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g,
    severity: 'critical',
    validate: (candidate) => shannonEntropy(candidate) > ASSIGNMENT_ENTROPY_THRESHOLD,
    beschreibung:
      'OpenAI API-Key (Präfix sk-…, auch sk-proj-/sk-svcacct-/sk-admin-). Anthropic-Schlüssel (sk-ant-…) sind ausgenommen; eine Entropie-Prüfung vermeidet Treffer auf gewöhnliche Bezeichner.',
  },
  {
    id: 'github-token',
    name: 'GitHub-Token',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})/g,
    severity: 'critical',
    beschreibung:
      'GitHub-Token: klassische Tokens (ghp_/gho_/ghu_/ghs_/ghr_) und Fine-grained Personal Access Tokens (github_pat_…).',
  },
  {
    id: 'slack-token',
    name: 'Slack-Token',
    regex: /\bxox[abeoprs]-[A-Za-z0-9-]{10,}/g,
    severity: 'high',
    beschreibung: 'Slack-Token (xoxb-, xoxp-, xoxa-, xoxs-, xoxr-, xoxe-, xoxo-…).',
  },
  {
    id: 'jwt',
    name: 'JSON Web Token (JWT)',
    regex: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{8,}/g,
    severity: 'medium',
    beschreibung:
      'JSON Web Token: drei base64url-Teile (Header.Payload.Signatur), Header und Payload beginnen mit eyJ ({"…).',
  },
  {
    id: 'provider-token',
    name: 'Token eines bekannten Anbieters',
    regex:
      /(?<![A-Za-z0-9])(?:[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/=]{20,}|sbp_[0-9a-f]{40}|sb_secret_[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|hf_[A-Za-z0-9]{30,}|dckr_pat_[A-Za-z0-9_-]{20,}|do[opr]_v1_[0-9a-f]{64}|shp(?:at|ca|pa|ss)_[0-9a-f]{32}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}|AIza[A-Za-z0-9_-]{35}|GOCSPX-[A-Za-z0-9_-]{20,}|xapp-[A-Za-z0-9-]{20,}|key-[0-9a-f]{32})(?![A-Za-z0-9])/g,
    severity: 'critical',
    beschreibung:
      'Token mit bekanntem Anfang: sk_live_, whsec_, Supabase, GitLab, npm, PyPI, Hugging Face, Docker Hub, DigitalOcean, Shopify, SendGrid, Google, Slack-App, Mailgun.',
  },
  {
    id: 'url-credentials',
    name: 'Zugangsdaten in URL',
    // Der Nutzername darf leer sein (protokoll://:passwort@host); der
    // Passwort-Teil greift greedy bis zum LETZTEN @ vor dem Host, damit auch
    // Passwörter mit @ (nutzer:p@ss@host) vollständig redigiert werden.
    regex: /(?<=\b[a-z][a-z0-9+.-]*:\/\/)[^\s:@/"'`]*:[^\s/"'`]+(?=@)/gi,
    severity: 'high',
    // `nutzer:$PASSWORT@host` verweist nur auf eine Variable.
    validate: (candidate) => !istKeinWert(candidate.slice(candidate.indexOf(':') + 1), true),
    beschreibung:
      'Benutzername (auch leer) und Passwort im Userinfo-Teil einer URL (protokoll://nutzer:passwort@host, auch protokoll://:passwort@host und Passwörter mit @). Ersetzt wird nur nutzer:passwort; Protokoll und Host bleiben als Metadaten erhalten.',
  },
  {
    id: 'env-assignment',
    name: '.env-Zuweisung mit sensiblem Namen',
    // Feuert am Zeilenanfang (auch hinter einem Diff-Marker +/-) UND hinter
    // Shell-Trennern (; && || | & () ), damit auch Diff-Hunks
    // (`+export DB_PASSWORD=…`) und verkettete Kommandos
    // (`curl … && export DB_PASSWORD=…`) erfasst werden. Der Variablenname darf
    // ein Präfix tragen (DB_PASSWORD, MYSQL_PASSWORD, AWS_SECRET_KEY).
    //
    // Der UNANGEFÜHRTE Wert endet an Whitespace und Shell-Metazeichen
    // (; & | < > ( ) `): So wird bei `export DB_PASSWORD=weak && rm -rf /data`
    // NUR `weak` redigiert — das Folgekommando bleibt in der Audit-Akte sichtbar
    // (keine Evidenz-Zerstörung). Werte mit Leerzeichen deckt die ANGEFÜHRTE
    // Variante (sensitive-assignment-quoted) ab. `#` ist kein
    // Terminator: es ist ein gültiges Passwort-Zeichen (P@ss#w0rd); ein echter
    // Shell-Kommentar steht immer hinter Whitespace und wird darum bereits
    // durch `\s` abgeschnitten.
    // Der Variablenname wird als EINE eindeutige Klasse [A-Z0-9_]+ konsumiert
    // (linear); ein verankerter Lookahead erzwingt, dass darin ein sensibles
    // Keyword als eigenständiger, per Unterstrich abgegrenzter Namensteil
    // vorkommt. Das ersetzt das frühere
    // `(?:[A-Z0-9]+_)*KEYWORD(?:_[A-Z0-9]+)*`, dessen mehrdeutige, verschachtelte
    // Quantoren katastrophales O(n²)-Backtracking (ReDoS) ermöglichten.
    regex:
      /(?:^[ \t]*(?:[+-][ \t]*)?|[;&|(][ \t]*)(?:export[ \t]+)?(?=[A-Z0-9_]*?(?:PASSWORD|PASSWD|PASSPHRASE|PASSWORT|KENNWORT|APIKEY|SSHPASS|_PASS(?![A-Z0-9])|_PWD(?![A-Z0-9])|(?<![A-Z0-9])(?:SECRET|TOKEN|KEY|CREDENTIALS?)(?![A-Z0-9])))([A-Z0-9_]+)[ \t]*=[ \t]*("[^"\n]*"|'[^'\n]*'|[^\s;&|<>()`]+)/gm,
    severity: 'high',
    valueGroup: 2,
    validate: (candidate, { kopf }) => {
      const [, zeichen = '', kern = candidate] = /^(["'])(.*)\1$/.exec(candidate) ?? [];
      return istGeheimeVariable(kopf[1] ?? '', kern, zeichen !== "'");
    },
    beschreibung:
      'Zuweisung im .env-Stil (NAME=Wert), deren Variablenname ein sensibles Namenssegment enthält (SECRET, PASSWORD, PASS, TOKEN, KEY, CREDENTIAL), auch in Diff-Hunks und verketteten Bash-Kommandos. Nur der Wert wird ersetzt (angeführt oder bis zum nächsten Shell-Trenner), der Name und Folgekommandos bleiben erhalten.',
  },
  {
    id: 'generic-api-key',
    name: 'Generische API-Key-/Token-Zuweisung',
    regex:
      /(?<![A-Za-z0-9_])(?:[A-Za-z0-9]+_)?(?:api[_-]?key|api[_-]?secret|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|token|secret|password|passwd|passwort|kennwort)\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9_+/=.-]{16,})["']?/gi,
    severity: 'medium',
    valueGroup: 1,
    // NUR die Pfad-Ausnahme, NICHT die Hex-/ULID-/UUID-Negativliste:
    // Der Zuweisungskontext (token=…, secret=…) ist Signal genug — auch
    // 32/40-stellige Hex-API-Keys (z. B. Datadog, Webhook-Secrets) werden
    // hier redigiert. Die volle Negativliste gilt nur für den kontextfreien
    // High-Entropy-Detektor.
    validate: (candidate) =>
      shannonEntropy(candidate) > ASSIGNMENT_ENTROPY_THRESHOLD &&
      !isLikelyPathToken(candidate) &&
      !istKeinWert(candidate) &&
      // Zugriff im Quelltext: `token = antwort.daten.zugriffsToken`
      (!ZUGRIFFSKETTE.test(candidate) || wirktZufaellig(candidate)),
    beschreibung:
      'Generische Zuweisung eines Geheimnisses (api_key=…, token: "…", password=…) mit ausreichend zufälligem Wert (Shannon-Entropie). Nur der Wert wird ersetzt. Im Zuweisungskontext werden auch Hex-Werte (32/40 Zeichen) redigiert.',
  },
  ...NAMENSMUSTER,
  {
    id: 'pan-number',
    name: 'Zahlungskartennummer (PAN)',
    regex: /(?<![A-Za-z0-9]|\d\.)\d{13,19}(?![A-Za-z0-9])/g,
    severity: 'high',
    validate: istKartennummer,
    beschreibung:
      '13- bis 19-stellige Ziffernfolge mit gültiger Luhn-Prüfsumme (Kreditkarten-/PAN-Format). Dazu muss der Anfang zu einem Kartennetz passen; das hält Kennungen und Zeitstempel heraus.',
  },
  {
    id: 'high-entropy-symbol',
    name: 'High-Entropy-String mit Passwort-Satzzeichen',
    // Wie `high-entropy`, aber die Zeichenklasse umfasst zusätzlich
    // gebräuchliche Passwort-Satzzeichen (@ ! # $ % ^ & * ? ~ sowie . und ,).
    // Ohne diese Erweiterung zerteilt ein einzelnes `@` den Wert in
    // Fragmente unterhalb der Mindestlänge — ein Passwort wie
    // `sup3rS3cr3tP@ssw0rd…` fiele komplett durch.
    regex:
      /(?<![A-Za-z0-9+/=_@!#$%^&*?,.~-])[A-Za-z0-9+/=_@!#$%^&*?,.~-]{20,}(?![A-Za-z0-9+/=_@!#$%^&*?,.~-])/g,
    severity: 'low',
    validate: (candidate) =>
      candidate.length >= HIGH_ENTROPY_MIN_LENGTH &&
      // Nur zuständig, wenn wirklich ein Passwort-Satzzeichen enthalten ist —
      // `.`, `,` und `-` allein (Dateinamen, Versionen, Aufzählungen) genügen
      // NICHT; reine Basisklassen-Tokens behandelt `high-entropy`.
      /[@!#$%^&*?~]/.test(candidate) &&
      shannonEntropy(candidate) > HIGH_ENTROPY_THRESHOLD &&
      !EMAIL_LIKE.test(candidate) &&
      !isLikelyFalsePositiveToken(candidate) &&
      wirktZufaellig(candidate),
    beschreibung:
      'Alleinstehender String mit hoher Shannon-Entropie (> 4,0 Bit/Zeichen bei Länge ≥ 20), der gebräuchliche Passwort-Satzzeichen (@, !, #, $, %, ^, &, *, ?, ~) enthält. E-Mail-Adressen und die Negativliste des generischen Detektors sind ausgenommen.',
  },
  {
    id: 'high-entropy',
    name: 'High-Entropy-String',
    regex: /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{20,}(?![A-Za-z0-9+/=_-])/g,
    severity: 'low',
    validate: (candidate) =>
      candidate.length >= HIGH_ENTROPY_MIN_LENGTH &&
      shannonEntropy(candidate) > HIGH_ENTROPY_THRESHOLD &&
      !isLikelyFalsePositiveToken(candidate) &&
      wirktZufaellig(candidate),
    beschreibung:
      'Alleinstehender String mit hoher Shannon-Entropie (> 4,0 Bit/Zeichen bei Länge ≥ 20): konservativ mit Negativliste (Hex-Hashes wie in der Hash-Kette, ULIDs/Event-IDs, UUIDs, Dateipfade), um Fehlalarme zu vermeiden.',
  },
];

/** Alle Muster-IDs der Bibliothek (in Prioritätsreihenfolge). */
export const SECRET_PATTERN_IDS: readonly string[] = SECRET_PATTERNS.map((pattern) => pattern.id);

/** Liefert ein Muster anhand seiner ID oder `undefined`. */
export function getSecretPattern(id: string): SecretPattern | undefined {
  return SECRET_PATTERNS.find((pattern) => pattern.id === id);
}
