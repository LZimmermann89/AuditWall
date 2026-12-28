/**
 * Redaktions-Engine von AuditWall.
 *
 * - {@link redactText}: scannt einen Text mit der Muster-Bibliothek und
 *   ersetzt jeden Fund durch den Platzhalter `[REDACTED:<pattern-id>]`.
 * - {@link redactValue}: rekursive Redaktion über Objekte und Arrays;
 *   Fundstellen werden JSONPath-artig adressiert (`$.tool.input.command`).
 *
 * Schlüsselkontext (Modus 2/3):
 * - Objekt-SCHLÜSSEL werden selbst gescannt: Ein Secret als JSON-Key
 *   (z. B. `{"sk-ant-…": "meta"}`) wird durch den Platzhalter ersetzt;
 *   Kollisionen werden per Suffix `#2`, `#3`, … aufgelöst.
 * - Steht ein Objekt-Key für ein Geheimnis (`password`, `apiKey`,
 *   `access_token`), wird sein Wert IMMER ersetzt, auch ein kurzer oder
 *   einfacher. Dasselbe gilt für die Einträge eines Behälters (`secrets`,
 *   `credentials`) und für Paare aus `name` und `value`.
 * - Enthält der Key nur irgendwo ein sensibles Namenssegment (`token_type`,
 *   `key`), wird der Wert erst bei ausreichendem Zufallsgehalt ersetzt, ohne
 *   die Pfad-/Hex-Negativliste des generischen Detektors. Beides trägt die
 *   Muster-ID {@link SENSITIVE_KEY_VALUE_PATTERN_ID}.
 * - Fundstellen (`location`) werden ausschließlich aus REDIGIERTEN
 *   Schlüsseln aufgebaut — `redactions.jsonl` und die Redaktionsberichte
 *   bleiben garantiert secretfrei.
 *
 * Modus 1 (`minimal`) arbeitet als Metadaten-Projektion:
 * Pfad-Metadaten (`file_path`, `path`, `notebook_path`, `file_paths`)
 * bleiben erhalten (zusätzlich Secret-gescannt), Zahlen/Wahrheitswerte nur
 * unter bekannten Metadaten-Schlüsseln (`exit_code`, `duration_ms`, …) —
 * alle übrigen Inhalte (auch Zahlen und Wahrheitswerte) werden durch
 * `[NICHT ERFASST: Redaktionsmodus 1]` ersetzt.
 *
 * Garantie: Die zurückgegebenen `findings` enthalten NIEMALS den gefundenen
 * Rohwert — nur Muster-ID, Schweregrad, Fundstelle und den Platzhalter.
 */

import {
  ASSIGNMENT_ENTROPY_THRESHOLD,
  SECRET_PATTERNS,
  isSensitiveKeyName,
  istKartennummer,
  shannonEntropy,
  type SecretPattern,
  type SecretSeverity,
} from './patterns.js';
import {
  istBeschreibung,
  istGeheimerWert,
  istGeheimnisBehaelter,
  istKeinWert,
  istPasswortName,
  istVariablenname,
} from './geheimnis-namen.js';
import { DEFAULT_REDACTION_MODE, MODE_1_PLACEHOLDER, type RedactionMode } from './modes.js';

/**
 * Muster-ID der Schlüsselkontext-Redaktion: Wert unter einem Objekt-Schlüssel,
 * dessen Name auf ein Geheimnis hinweist (siehe Modulkopf).
 */
export const SENSITIVE_KEY_VALUE_PATTERN_ID = 'sensitive-key-value';

/** Muster-ID für als JSON-Zahl gespeicherte Kartennummern (Luhn-geprüft). */
const PAN_NUMBER_PATTERN_ID = 'pan-number';

/** Muster-ID des Kürzungs-Markers bei überlangen Einzeltexten. */
export const SCAN_TRUNCATED_PATTERN_ID = 'scan-truncated';

/**
 * Obergrenze der Zeichenzahl, die EIN Text-Scan verarbeitet. Über dieser Grenze
 * würde die V8-Regex-Engine bei bestimmten Look-around-Mustern über einen
 * einzigen riesigen Treffer rekursiv absteigen und mit einem
 * `RangeError: Maximum call stack size exceeded` abstürzen (empirisch ab
 * ~20 MB). Ein Absturz würde — fail-open gefangen — dazu führen, dass große
 * Tool-Payloads WEDER redigiert NOCH protokolliert werden (stille Audit-Lücke).
 * Wir kappen deshalb den Scan bei 4 MiB: der Kopf wird regulär redigiert, der
 * Rest wird NICHT im Klartext übernommen, sondern durch einen ehrlichen
 * Kürzungs-Marker ersetzt (Rohwerte des Rests werden also nie gespeichert).
 * Realistische Audit-Inhalte (Diffs, Ausgaben) liegen weit darunter.
 */
export const MAX_SCAN_LENGTH = 4 * 1024 * 1024;

/**
 * Pfad-Metadaten-Schlüssel, deren String-Werte in Modus 1 erhalten bleiben
 * („Toolname, Zeit, betroffene Pfade, Exit-Code“). Die Werte
 * durchlaufen zusätzlich den Standard-Secret-Scan.
 */
const MODE_1_PATH_KEYS: ReadonlySet<string> = new Set([
  'file_path',
  'path',
  'notebook_path',
  'file_paths',
]);

/**
 * Metadaten-Schlüssel, deren Zahlen/Wahrheitswerte in Modus 1 erhalten
 * bleiben. Alle anderen Zahlen/Wahrheitswerte werden ersetzt — numerische
 * Geheimnisse (PIN, Kartennummer als JSON-Zahl) sind keine Metadaten.
 */
const MODE_1_SCALAR_KEYS: ReadonlySet<string> = new Set([
  'exit_code',
  'duration_ms',
  'duration',
  'timeout',
  'success',
  'is_error',
  'interrupted',
]);

/** Ein einzelner Redaktionsfund — ohne den Rohwert. */
export interface RedactionFinding {
  /** ID des ausgelösten Musters (siehe patterns.ts). */
  pattern_id: string;
  /** Schweregrad des Funds. */
  severity: SecretSeverity;
  /**
   * Fundstelle: bei Texten `Zeile <n>`, bei Objekten JSONPath-artig
   * inklusive Zeile innerhalb des Strings, z. B. `$.tool.input.command (Zeile 2)`.
   * Pfade werden aus REDIGIERTEN Schlüsseln gebaut — nie aus Rohwerten.
   */
  location: string;
  /** Der eingesetzte Platzhalter, z. B. `[REDACTED:aws-access-key-id]`. */
  replacement: string;
}

/** Ergebnis von {@link redactText}. */
export interface RedactTextResult {
  redacted: string;
  findings: RedactionFinding[];
}

/** Ergebnis von {@link redactValue}. */
export interface RedactValueResult {
  redacted: unknown;
  findings: RedactionFinding[];
}

/** Baut den Platzhalter für eine Muster-ID: `[REDACTED:<pattern-id>]`. */
export function redactionPlaceholder(patternId: string): string {
  return `[REDACTED:${patternId}]`;
}

interface AcceptedMatch {
  start: number;
  end: number;
  pattern: SecretPattern;
}

/**
 * Überlappungsprüfung per binärer Suche über eine nach `start` sortierte
 * Liste NICHT überlappender Intervalle (dadurch ist auch `end` sortiert).
 * O(log n) pro Kandidat statt Linearscan — großer Tool-Output darf den
 * Hook-Ingest nicht minutenlang blockieren.
 */
function overlapsSorted(sorted: readonly AcceptedMatch[], start: number, end: number): boolean {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((sorted[mid] as AcceptedMatch).end <= start) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo < sorted.length && (sorted[lo] as AcceptedMatch).start < end;
}

/** Merge zweier nach `start` sortierter, gegenseitig überlappungsfreier Listen. */
function mergeSorted(a: readonly AcceptedMatch[], b: readonly AcceptedMatch[]): AcceptedMatch[] {
  if (b.length === 0) {
    return a as AcceptedMatch[];
  }
  const ergebnis: AcceptedMatch[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if ((a[i] as AcceptedMatch).start <= (b[j] as AcceptedMatch).start) {
      ergebnis.push(a[i] as AcceptedMatch);
      i += 1;
    } else {
      ergebnis.push(b[j] as AcceptedMatch);
      j += 1;
    }
  }
  while (i < a.length) {
    ergebnis.push(a[i] as AcceptedMatch);
    i += 1;
  }
  while (j < b.length) {
    ergebnis.push(b[j] as AcceptedMatch);
    j += 1;
  }
  return ergebnis;
}

/**
 * Führt ein Muster mit garantierten `g`- und `d`-Flags aus (das `d`-Flag
 * liefert exakte Positionen der Capture-Gruppen für `valueGroup`).
 */
function withEngineFlags(pattern: SecretPattern): RegExp {
  let flags = pattern.regex.flags;
  if (!flags.includes('g')) {
    flags += 'g';
  }
  if (!flags.includes('d')) {
    flags += 'd';
  }
  return new RegExp(pattern.regex.source, flags);
}

/** Position der ersten Gruppe, die am Treffer beteiligt ist. */
function ersteGruppe(
  match: RegExpExecArray,
  gruppen: readonly number[],
): readonly [number, number] | undefined {
  for (const gruppe of gruppen) {
    const range = match.indices?.[gruppe];
    if (range !== undefined) return range;
  }
  return undefined;
}

/** Ausdrücke mit den Flags der Engine, einmal je Muster gebaut. */
const WERTAUSDRUECKE = new Map<RegExp, RegExp>();

function wertausdruck(regex: RegExp): RegExp {
  let bereit = WERTAUSDRUECKE.get(regex);
  if (bereit === undefined) {
    bereit = new RegExp(regex.source, `${regex.flags.replace(/[dgy]/g, '')}dy`);
    WERTAUSDRUECKE.set(regex, bereit);
  }
  return bereit;
}

/** Bereich des Geheimnisses in einem Treffer oder `undefined`, wenn es keins gibt. */
function leseWert(
  pattern: SecretPattern,
  match: RegExpExecArray,
): readonly [number, number] | undefined {
  const start = match.index;
  const end = start + match[0].length;
  if (pattern.value !== undefined) {
    const { when, regex } = pattern.value;
    if (when !== undefined && !when(match)) return undefined;
    const ausdruck = wertausdruck(typeof regex === 'function' ? regex(match) : regex);
    ausdruck.lastIndex = end;
    const wert = ausdruck.exec(match.input);
    if (wert === null) return undefined;
    return ersteGruppe(
      wert,
      wert.slice(1).map((_, index) => index + 1),
    );
  }
  if (pattern.valueGroup !== undefined) {
    const { valueGroup } = pattern;
    return ersteGruppe(match, typeof valueGroup === 'number' ? [valueGroup] : valueGroup);
  }
  return [start, end];
}

/** Schon ersetzt: Ein zweiter Durchlauf lässt den Text unverändert. */
const PLATZHALTER = /^\[REDACTED:[a-z0-9-]+\]$/;

/** Ab dieser Länge wird in einem abgelehnten Wert nicht noch einmal gesucht. */
const NACHSUCHE_GRENZE = 256;

/**
 * Sammelt alle Treffer sämtlicher Muster über dem Text.
 * Die Reihenfolge in {@link SECRET_PATTERNS} ist Prioritätsreihenfolge:
 * Überlappende Treffer späterer (generischerer) Muster werden verworfen.
 * `accepted` bleibt dauerhaft nach `start` sortiert (die Treffer EINES
 * Musters liefert die Regex-Engine bereits sortiert und überlappungsfrei).
 */
function collectMatches(text: string): AcceptedMatch[] {
  let accepted: AcceptedMatch[] = [];
  for (const pattern of SECRET_PATTERNS) {
    const regex = withEngineFlags(pattern);
    const neue: AcceptedMatch[] = [];
    let match: RegExpExecArray | null;
    while ((match = regex.exec(text)) !== null) {
      const full = match[0];
      if (full.length === 0) {
        regex.lastIndex += 1;
        continue;
      }
      const range = leseWert(pattern, match);
      if (range === undefined || range[1] <= range[0]) {
        continue;
      }
      const [start, end] = range;
      const candidate = text.slice(start, end);
      const treffer = { kopf: match, danach: text.charAt(end) };
      const gueltig =
        !PLATZHALTER.test(candidate) && pattern.validate?.(candidate, treffer) !== false;
      // Der Kopf endet vor dem Wert: Ein ersetzter Wert ist erledigt, in einem
      // abgelehnten kann noch ein Geheimnis stecken.
      if (pattern.value !== undefined && (gueltig || candidate.length > NACHSUCHE_GRENZE)) {
        regex.lastIndex = end;
      }
      if (!gueltig || overlapsSorted(accepted, start, end)) {
        continue;
      }
      neue.push({ start, end, pattern });
    }
    accepted = mergeSorted(accepted, neue);
  }
  return accepted;
}

/**
 * Offsets aller `\n`-Zeichen (einmal pro Text aufgebaut). Zeilennummern
 * werden darüber per binärer Suche bestimmt — statt für jeden Treffer den
 * Text erneut ab Offset 0 zu durchlaufen.
 */
function buildNewlineOffsets(text: string): number[] {
  const offsets: number[] = [];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10 /* \n */) {
      offsets.push(i);
    }
  }
  return offsets;
}

/** 1-basierte Zeilennummer an einem Offset (binäre Suche über die \n-Offsets). */
function lineNumberAt(newlineOffsets: readonly number[], offset: number): number {
  let lo = 0;
  let hi = newlineOffsets.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((newlineOffsets[mid] as number) < offset) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo + 1;
}

/**
 * Redigiert einen überlangen Text: nur der Kopf (bis {@link MAX_SCAN_LENGTH})
 * wird gescannt, der Rest wird durch einen Kürzungs-Marker ersetzt
 * (NICHT im Klartext übernommen). Verhindert die unkontrollierte V8-Regex-
 * Rekursion auf pathologisch großen Eingaben (siehe {@link MAX_SCAN_LENGTH}).
 */
function redactTruncated(text: string, locationPrefix?: string): RedactTextResult {
  const head = redactTextInternal(text.slice(0, MAX_SCAN_LENGTH), locationPrefix);
  const entfernt = text.length - MAX_SCAN_LENGTH;
  const marker = `[REDAKTION: Eingabe für den Secret-Scan gekürzt: ${entfernt} Zeichen wurden nicht gescannt und nicht im Klartext gespeichert]`;
  head.findings.push({
    pattern_id: SCAN_TRUNCATED_PATTERN_ID,
    severity: 'low',
    location: locationPrefix === undefined ? 'Kürzung' : `${locationPrefix} (Kürzung)`,
    replacement: marker,
  });
  return { redacted: `${head.redacted}\n${marker}`, findings: head.findings };
}

/** Kern der Text-Redaktion; `locationPrefix` ist der JSONPath des Strings. */
function redactTextInternal(text: string, locationPrefix?: string): RedactTextResult {
  if (text.length > MAX_SCAN_LENGTH) {
    return redactTruncated(text, locationPrefix);
  }
  const matches = collectMatches(text);
  if (matches.length === 0) {
    return { redacted: text, findings: [] };
  }

  const newlineOffsets = buildNewlineOffsets(text);
  const findings: RedactionFinding[] = [];
  const teile: string[] = [];
  let cursor = 0;
  for (const match of matches) {
    const replacement = redactionPlaceholder(match.pattern.id);
    teile.push(text.slice(cursor, match.start), replacement);
    cursor = match.end;

    const line = lineNumberAt(newlineOffsets, match.start);
    const location =
      locationPrefix === undefined ? `Zeile ${line}` : `${locationPrefix} (Zeile ${line})`;
    findings.push({
      pattern_id: match.pattern.id,
      severity: match.pattern.severity,
      location,
      replacement,
    });
  }
  teile.push(text.slice(cursor));
  return { redacted: teile.join(''), findings };
}

/**
 * Redigiert einen Text gemäß Redaktionsmodus.
 *
 * - `minimal`: Der gesamte Inhalt wird durch {@link MODE_1_PLACEHOLDER}
 *   ersetzt; es werden keine Funde erhoben (Inhalt wird nicht erfasst).
 * - `standard` / `vollbeleg`: Secret-Scan; jeder Fund wird durch
 *   `[REDACTED:<pattern-id>]` ersetzt.
 */
export function redactText(
  text: string,
  mode: RedactionMode = DEFAULT_REDACTION_MODE,
): RedactTextResult {
  if (mode === 'minimal') {
    return { redacted: MODE_1_PLACEHOLDER, findings: [] };
  }
  return redactTextInternal(text);
}

/**
 * Redigiert einen beliebigen Wert rekursiv (Objekte, Arrays, Strings —
 * inklusive Objekt-Schlüsseln und, per Luhn-Prüfung, Kartennummern als
 * JSON-Zahl). `null` bleibt in allen Modi erhalten (trägt keinen Inhalt).
 *
 * Fundstellen werden JSONPath-artig adressiert, beginnend bei `$`, und aus
 * REDIGIERTEN Schlüsseln gebaut.
 */
export function redactValue(
  value: unknown,
  mode: RedactionMode = DEFAULT_REDACTION_MODE,
): RedactValueResult {
  const findings: RedactionFinding[] = [];
  const redacted = redactNode(value, mode, '$', findings, new WeakSet(), OHNE_KONTEXT);
  return { redacted, findings };
}

/** Was die umgebenden Schlüssel über einen Wert sagen. */
interface Schluesselkontext {
  /** Nächster Objekt-Schlüssel; Array-Einträge erben den des Arrays. */
  readonly key: string | undefined;
  /** Der Wert liegt in einem Behälter voller Geheimnisse (`secrets`, `credentials`). */
  readonly imBehaelter: boolean;
  /** Der Wert ist der `value` zu einem `name`, der für ein Geheimnis steht. */
  readonly paarname?: string;
}

const OHNE_KONTEXT: Schluesselkontext = { key: undefined, imBehaelter: false };

/** Verlangt der Schlüsselkontext, dass der Wert ersetzt wird? */
function istImKontextGeheim(value: string, kontext: Schluesselkontext): boolean {
  const { key, imBehaelter, paarname } = kontext;
  if (key === undefined) return false;
  if (istGeheimerWert(paarname ?? key, value)) return true;
  if (imBehaelter && !istBeschreibung(key)) {
    // Eine Liste von Variablennamen (`secrets: ["DB_PASSWORD"]`) verrät nichts.
    return !istKeinWert(value) && !istVariablenname(value);
  }
  return isSensitiveKeyName(key) && shannonEntropy(value) > ASSIGNMENT_ENTROPY_THRESHOLD;
}

/** Vermerkt einen Fund im Schlüsselkontext und liefert den Platzhalter. */
function ersetzeImKontext(path: string, findings: RedactionFinding[]): string {
  const replacement = redactionPlaceholder(SENSITIVE_KEY_VALUE_PATTERN_ID);
  findings.push({
    pattern_id: SENSITIVE_KEY_VALUE_PATTERN_ID,
    severity: 'high',
    location: `${path} (Zeile 1)`,
    replacement,
  });
  return replacement;
}

/** Redigiert einen String-Wert unter Berücksichtigung des Schlüsselkontexts. */
function redactStringNode(
  value: string,
  mode: RedactionMode,
  path: string,
  findings: RedactionFinding[],
  kontext: Schluesselkontext,
): string {
  if (mode === 'minimal') {
    if (kontext.key !== undefined && MODE_1_PATH_KEYS.has(kontext.key)) {
      // Pfad-Metadatum: bleibt erhalten, wird aber gescannt.
      const result = redactTextInternal(value, path);
      findings.push(...result.findings);
      return result.redacted;
    }
    return MODE_1_PLACEHOLDER;
  }

  if (istImKontextGeheim(value, kontext)) {
    return ersetzeImKontext(path, findings);
  }

  const result = redactTextInternal(value, path);
  findings.push(...result.findings);
  return result.redacted;
}

/** Redigiert eine Zahl (Modus 1: Metadaten-Whitelist; sonst Passwortname und Kartennummer). */
function redactNumberNode(
  value: number,
  mode: RedactionMode,
  path: string,
  findings: RedactionFinding[],
  kontext: Schluesselkontext,
): unknown {
  if (mode === 'minimal') {
    return kontext.key !== undefined && MODE_1_SCALAR_KEYS.has(kontext.key)
      ? value
      : MODE_1_PLACEHOLDER;
  }
  if (istPasswortName(kontext.paarname ?? kontext.key ?? '')) {
    return ersetzeImKontext(path, findings);
  }
  if (Number.isSafeInteger(value) && value > 0) {
    const digits = String(value);
    if (digits.length >= 13 && digits.length <= 19 && istKartennummer(digits)) {
      const replacement = redactionPlaceholder(PAN_NUMBER_PATTERN_ID);
      findings.push({
        pattern_id: PAN_NUMBER_PATTERN_ID,
        severity: 'high',
        location: `${path} (Zeile 1)`,
        replacement,
      });
      return replacement;
    }
  }
  return value;
}

/**
 * Vergibt einen im Zielobjekt noch nicht belegten Schlüssel; Kollisionen
 * (z. B. zwei redigierte Secret-Keys mit identischem Platzhalter) werden
 * per Suffix `#2`, `#3`, … aufgelöst.
 */
function uniqueKey(target: Record<string, unknown>, wunsch: string): string {
  if (!Object.hasOwn(target, wunsch)) {
    return wunsch;
  }
  let suffix = 2;
  while (Object.hasOwn(target, `${wunsch}#${suffix}`)) {
    suffix += 1;
  }
  return `${wunsch}#${suffix}`;
}

/**
 * Scannt einen Objekt-SCHLÜSSEL selbst auf Secrets und liefert den (ggf.
 * redigierten) Schlüssel für das Zielobjekt. Die Fundstelle wird aus dem
 * bereits REDIGIERTEN Schlüssel gebaut — nie aus dem Rohwert.
 */
function redactObjectKey(
  key: string,
  parentPath: string,
  target: Record<string, unknown>,
  findings: RedactionFinding[],
): string {
  const scan = redactTextInternal(key);
  const finalKey = uniqueKey(target, scan.redacted);
  if (scan.findings.length > 0) {
    const location = `${parentPath}${formatPathKey(finalKey)} (Objektschlüssel)`;
    for (const finding of scan.findings) {
      findings.push({ ...finding, location });
    }
  }
  return finalKey;
}

/** Der Name aus einem Paar wie `{ name: "DB_PASSWORD", value: "…" }`. */
function paarnameVon(objekt: object): string | undefined {
  const { name, key } = objekt as { name?: unknown; key?: unknown };
  if (typeof name === 'string') return name;
  return typeof key === 'string' ? key : undefined;
}

function redactNode(
  value: unknown,
  mode: RedactionMode,
  path: string,
  findings: RedactionFinding[],
  seen: WeakSet<object>,
  kontext: Schluesselkontext,
): unknown {
  if (typeof value === 'string') {
    return redactStringNode(value, mode, path, findings, kontext);
  }
  if (typeof value === 'number') {
    return redactNumberNode(value, mode, path, findings, kontext);
  }
  if (typeof value === 'boolean') {
    if (mode === 'minimal') {
      return kontext.key !== undefined && MODE_1_SCALAR_KEYS.has(kontext.key)
        ? value
        : MODE_1_PLACEHOLDER;
    }
    return value;
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (seen.has(value)) {
    throw new Error(`Redaktion abgebrochen: zirkuläre Objektstruktur bei ${path} erkannt.`);
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      // Array-Einträge erben den Schlüsselkontext des Arrays
      // (z. B. file_paths: [...] oder tokens: [...]).
      return value.map((item, index) =>
        redactNode(item, mode, `${path}[${index}]`, findings, seen, kontext),
      );
    }
    const result: Record<string, unknown> = {};
    const paarname = paarnameVon(value);
    for (const [key, entry] of Object.entries(value)) {
      const finalKey = redactObjectKey(key, path, result, findings);
      result[finalKey] = redactNode(
        entry,
        mode,
        `${path}${formatPathKey(finalKey)}`,
        findings,
        seen,
        // Der Schlüsselkontext für den Wert ist der ORIGINAL-Schlüssel
        // (nur intern verwendet, taucht in keinem Finding auf) — sonst
        // würde ein redigierter Schlüssel den Kontext verlieren.
        {
          key,
          imBehaelter: kontext.imBehaelter || istGeheimnisBehaelter(key),
          ...(key === 'value' && paarname !== undefined ? { paarname } : {}),
        },
      );
    }
    return result;
  } finally {
    seen.delete(value);
  }
}

/** JSONPath-Schreibweise für einen Objektschlüssel (`.key` oder `["key"]`). */
function formatPathKey(key: string): string {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(key) ? `.${key}` : `["${key.replaceAll('"', '\\"')}"]`;
}
