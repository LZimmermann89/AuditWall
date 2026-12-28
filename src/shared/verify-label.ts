/**
 * Der EINE, geteilte Wortlaut des Hash-Ketten-Zustands („Hash-Kette gültig" /
 * „Hash-Kette ungültig"). Im `shared`-Projekt,
 * damit sowohl der Main-seitige Test (echter `verifySession`-Handler,
 * `src/main/verify-tamper.test.ts`) als auch die Renderer-Helfer
 * (`src/renderer/verify.ts`) exakt denselben Text verwenden — ohne die
 * Projekt-Grenzen main ↔ renderer im `tsc -b` zu überschreiten.
 *
 * Reine Konstanten/Funktion, kein Node-/DOM-/Electron-Import.
 */

/** Das feste Label „Hash-Kette gültig/ungültig". */
export function hashKettenLabel(valide: boolean): string {
  return valide ? 'Hash-Kette gültig' : 'Hash-Kette ungültig';
}

/** CSS-Statusklasse für einen gültig/ungültig-Zustand (Spiegel von format.ts). */
export function hashKettenKlasse(valide: boolean): string {
  return valide ? 'status status--ok' : 'status status--fehler';
}
