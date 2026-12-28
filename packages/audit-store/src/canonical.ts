/**
 * Deterministische JSON-Kanonisierung (vereinfachtes RFC-8785-Prinzip).
 *
 * Regeln (siehe auch docs/HASH-KETTE.md):
 *   - Objekt-Schlüssel werden rekursiv alphabetisch sortiert
 *     (UTF-16-Code-Unit-Reihenfolge, d. h. `Array.prototype.sort()` ohne Comparator).
 *   - Ausgabe ohne Whitespace (kein Einrücken, keine Leerzeichen nach `:` oder `,`).
 *   - Strings werden nach JSON-Regeln maskiert (`JSON.stringify`); Nicht-ASCII-Zeichen
 *     bleiben unmaskiert erhalten und werden beim Schreiben UTF-8-kodiert.
 *   - Objekt-Einträge mit dem Wert `undefined` werden ausgelassen (wie `JSON.stringify`).
 *   - Nicht serialisierbare Werte (NaN, Infinity, BigInt, Funktionen, Symbole,
 *     `undefined` als Array-Element, Klasseninstanzen wie `Date`, zirkuläre
 *     Referenzen) führen zu einem Fehler, statt still verfälscht zu werden.
 *
 * Diese Kanonisierung ist die Grundlage der Hash-Kette: nur wenn zwei Prozesse
 * dasselbe Event byte-identisch serialisieren, sind die Hashes nachrechenbar.
 */

/**
 * Maximale Verschachtelungstiefe der Kanonisierung (Defense-in-Depth,
 * Stapelschutz). Reale Events sind flach (< 20 Ebenen); ein tief
 * verschachtelter, angreiferkontrollierter Wert darf die rekursive
 * Serialisierung NICHT mit `RangeError` (Stapelüberlauf) abstürzen lassen.
 * Statt still zu verfälschen wird ein klarer Fehler geworfen (der Aufrufer
 * behandelt ihn fail-closed, z. B. über einen Lücken-Marker). Der Wert liegt
 * weit über realen Events und weit unter der V8-Stapelgrenze.
 */
const MAX_CANONICAL_DEPTH = 500;

function serializeValue(value: unknown, seen: Set<object>, depth: number): string {
  if (value === null) {
    return 'null';
  }
  switch (typeof value) {
    case 'string':
      return JSON.stringify(value);
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) {
        throw new Error('Kanonisierung fehlgeschlagen: NaN und Infinity sind kein gültiges JSON.');
      }
      return JSON.stringify(value);
    case 'bigint':
      throw new Error('Kanonisierung fehlgeschlagen: BigInt-Werte sind kein gültiges JSON.');
    case 'undefined':
      throw new Error('Kanonisierung fehlgeschlagen: undefined ist kein gültiger JSON-Wert.');
    case 'function':
    case 'symbol':
      throw new Error(
        'Kanonisierung fehlgeschlagen: Funktionen und Symbole sind kein gültiges JSON.',
      );
    default:
      break;
  }

  const objekt = value as object;
  if (seen.has(objekt)) {
    throw new Error('Kanonisierung fehlgeschlagen: zirkuläre Referenz erkannt.');
  }
  if (depth >= MAX_CANONICAL_DEPTH) {
    throw new Error(
      'Kanonisierung fehlgeschlagen: Verschachtelung zu tief (Stack-Schutz, mögliche DoS-Nutzlast).',
    );
  }
  seen.add(objekt);

  let ergebnis: string;
  if (Array.isArray(objekt)) {
    const teile = objekt.map((element) => {
      if (element === undefined) {
        throw new Error(
          'Kanonisierung fehlgeschlagen: undefined ist als Array-Element nicht erlaubt.',
        );
      }
      return serializeValue(element, seen, depth + 1);
    });
    ergebnis = `[${teile.join(',')}]`;
  } else {
    const proto = Object.getPrototypeOf(objekt);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error(
        'Kanonisierung fehlgeschlagen: nur einfache Objekte und Arrays sind erlaubt (keine Klasseninstanzen wie Date oder Map).',
      );
    }
    const schluessel = Object.keys(objekt).sort();
    const teile: string[] = [];
    for (const key of schluessel) {
      const wert = (objekt as Record<string, unknown>)[key];
      if (wert === undefined) {
        continue; // wie JSON.stringify: undefined-Einträge werden ausgelassen
      }
      teile.push(`${JSON.stringify(key)}:${serializeValue(wert, seen, depth + 1)}`);
    }
    ergebnis = `{${teile.join(',')}}`;
  }

  seen.delete(objekt);
  return ergebnis;
}

/**
 * Serialisiert einen Wert deterministisch als kanonisches JSON
 * (rekursiv sortierte Schlüssel, ohne Whitespace, UTF-8-freundlich).
 */
export function canonicalJson(value: unknown): string {
  return serializeValue(value, new Set<object>(), 0);
}
