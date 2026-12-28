/**
 * Schlankes, eigenes Argument-Parsing der auditwall-CLI.
 *
 * OHNE externe Dependency (minimale Dependency-Fläche).
 * Unterstützt werden:
 *   - Positionsargumente (z. B. der Session-Bezeichner bei `verify <session>`)
 *   - Wert-Optionen  `--name <wert>` bzw. `--name=<wert>`
 *   - Schalter       `--flag`
 *
 * Unbekannte Optionen führen zu einem deutschen Bedienungsfehler (Exit 2).
 */

import { CliError } from './context.js';

/** Ergebnis des Argument-Parsings für ein Kommando. */
export interface ParsedArgs {
  /** Positionsargumente in Reihenfolge. */
  positionals: string[];
  /** Wert-Optionen, z. B. `{ workspace: "firma-x" }`. */
  options: Record<string, string>;
  /** Gesetzte Schalter, z. B. `--json`. */
  flags: Set<string>;
}

/** Erlaubte Optionen/Schalter eines Kommandos. */
export interface ArgSpec {
  /** Namen der Wert-Optionen (ohne `--`). */
  options?: readonly string[];
  /** Namen der Schalter (ohne `--`). */
  flags?: readonly string[];
  /** Maximale Anzahl Positionsargumente (Default 0). */
  maxPositionals?: number;
}

/**
 * Parst die Argumente eines Kommandos gegen dessen Spezifikation.
 * Wirft {@link CliError} (Exit 2) bei unbekannten Optionen, fehlenden
 * Optionswerten oder zu vielen Positionsargumenten.
 */
export function parseArgs(argv: readonly string[], spec: ArgSpec = {}): ParsedArgs {
  const erlaubteOptionen = new Set(spec.options ?? []);
  const erlaubteFlags = new Set(spec.flags ?? []);
  const maxPositionals = spec.maxPositionals ?? 0;

  const ergebnis: ParsedArgs = { positionals: [], options: {}, flags: new Set() };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] as string;
    if (arg.startsWith('--')) {
      const gleichPos = arg.indexOf('=');
      const name = (gleichPos === -1 ? arg.slice(2) : arg.slice(2, gleichPos)).trim();
      if (erlaubteFlags.has(name)) {
        if (gleichPos !== -1) {
          throw new CliError(`Der Schalter »--${name}« erwartet keinen Wert.`);
        }
        ergebnis.flags.add(name);
        continue;
      }
      if (erlaubteOptionen.has(name)) {
        let wert: string;
        if (gleichPos !== -1) {
          wert = arg.slice(gleichPos + 1);
        } else {
          i += 1;
          const naechstes = argv[i];
          if (naechstes === undefined || naechstes.startsWith('--')) {
            throw new CliError(`Die Option »--${name}« benötigt einen Wert.`);
          }
          wert = naechstes;
        }
        if (wert.trim() === '') {
          throw new CliError(`Die Option »--${name}« benötigt einen nicht-leeren Wert.`);
        }
        ergebnis.options[name] = wert;
        continue;
      }
      throw new CliError(`Unbekannte Option »${arg}«. Siehe »auditwall --help«.`);
    }
    if (ergebnis.positionals.length >= maxPositionals) {
      throw new CliError(`Unerwartetes Argument »${arg}«. Siehe »auditwall --help«.`);
    }
    ergebnis.positionals.push(arg);
  }

  return ergebnis;
}
