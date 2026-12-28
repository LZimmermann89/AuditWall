/**
 * Reiner Parser für Unified-Diffs (ohne DOM), damit die Diff-Darstellung als
 * pure Funktion unter vitest testbar ist. Der Parser interpretiert den Diff
 * NICHT als HTML — er klassifiziert jede Zeile und reicht ihren Text
 * unverändert weiter. Die eigentliche Ausgabe im Renderer erfolgt über
 * Preact-Textknoten, die jedes Sonderzeichen automatisch escapen (kein
 * HTML-/Script-Einschleusen aus einem manipulierten Diff möglich).
 */

/** Art einer Diff-Zeile (bestimmt die farbliche Darstellung). */
export type DiffZeilenArt = 'add' | 'del' | 'hunk' | 'meta' | 'context';

/** Eine geparste Diff-Zeile: Art + Rohtext (unverändert, wird escaped gerendert). */
export interface DiffZeile {
  art: DiffZeilenArt;
  text: string;
  /** Fortlaufende Nummer (1-basiert) für stabile Keys/Anzeige. */
  nr: number;
}

/** Obergrenze der geparsten Zeilen (Anzeige-DoS-Schutz). */
export const MAX_DIFF_ZEILEN = 20000;

/** Klassifiziert eine einzelne Diff-Zeile. */
export function klassifiziereZeile(zeile: string): DiffZeilenArt {
  if (zeile.startsWith('diff ') || zeile.startsWith('index ')) {
    return 'meta';
  }
  if (zeile.startsWith('+++') || zeile.startsWith('---')) {
    return 'meta';
  }
  if (zeile.startsWith('@@')) {
    return 'hunk';
  }
  if (zeile.startsWith('+')) {
    return 'add';
  }
  if (zeile.startsWith('-')) {
    return 'del';
  }
  return 'context';
}

/**
 * Zerlegt einen Unified-Diff-Text in klassifizierte Zeilen. Deterministisch,
 * linear in der Länge; ab {@link MAX_DIFF_ZEILEN} wird abgeschnitten.
 */
export function parseUnifiedDiff(text: string): DiffZeile[] {
  const roh = text.split('\n');
  // Ein abschließender Zeilenumbruch erzeugt eine leere Endzeile — die lassen wir weg.
  if (roh.length > 0 && roh[roh.length - 1] === '') {
    roh.pop();
  }
  const begrenzt = roh.slice(0, MAX_DIFF_ZEILEN);
  return begrenzt.map((zeile, i) => ({ art: klassifiziereZeile(zeile), text: zeile, nr: i + 1 }));
}

/** Zählt hinzugefügte/entfernte Zeilen (für eine Kurzstatistik über dem Diff). */
export function diffStatistik(zeilen: readonly DiffZeile[]): {
  hinzugefuegt: number;
  entfernt: number;
} {
  let hinzugefuegt = 0;
  let entfernt = 0;
  for (const z of zeilen) {
    if (z.art === 'add') {
      hinzugefuegt += 1;
    } else if (z.art === 'del') {
      entfernt += 1;
    }
  }
  return { hinzugefuegt, entfernt };
}

/** CSS-Klasse für eine Diff-Zeile. */
export function diffZeilenKlasse(art: DiffZeilenArt): string {
  return `diffzeile diffzeile--${art}`;
}
