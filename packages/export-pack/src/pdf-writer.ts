/**
 * Minimaler, eigener PDF-Writer (zero-dep, Node-Bordmittel).
 *
 * Erzeugt aus einer Liste einfacher Blöcke (Überschrift, Absatz, Aufzählung,
 * Tabelle, Trennlinie, Abstand) ein VALIDES PDF, das gängige Viewer öffnen:
 *   - Standardfont Helvetica / Helvetica-Bold OHNE Font-Embedding
 *     (die 14 Standardfonts sind laut PDF-Spezifikation immer verfügbar),
 *   - Textzeilen mit Wortumbruch, einfache Tabellen mit Gitter,
 *     automatischer Seitenumbruch,
 *   - korrekte Cross-Reference-Tabelle (xref) + Trailer + `startxref`/`%%EOF`.
 *
 * KEINE Runtime-Dependency, KEIN Netzwerk. Die Ausgabe ist
 * DETERMINISTISCH: es wird KEIN Date.now()/kein Zeitstempel eingebettet, sodass
 * zwei Läufe mit denselben Blöcken byte-identische PDFs liefern.
 *
 * Zeichenkodierung: die Fonts nutzen `WinAnsiEncoding`; Texte werden über
 * {@link toWinAnsi} nach WinAnsi abgebildet (deutsche Umlaute/ß und die
 * gängigen Satzzeichen „ " – … • werden korrekt dargestellt). Nicht abbildbare
 * Zeichen (z. B. Emoji) werden zu „?“ — es findet KEINE Zeichen-Injektion in
 * die PDF-Syntax statt: `(`, `)` und `\` werden escaped.
 *
 * Alle Schleifen sind index-/längenbasiert und linear in der Eingabegröße
 * (kein ReDoS, kein O(n²)).
 */

/** Ein Layout-Block des Berichts. */
export type PdfBlock =
  | { type: 'heading'; text: string; level?: 1 | 2 | 3 }
  | { type: 'paragraph'; text: string }
  | { type: 'bullet'; text: string }
  | { type: 'spacer'; height?: number }
  | { type: 'rule' }
  /** `weights`: Verhältnis der Spaltenbreiten; ohne Angabe sind alle gleich breit. */
  | { type: 'table'; headers: string[]; rows: string[][]; weights?: number[] };

/** Optionen für {@link renderPdf}. */
export interface PdfOptions {
  /** Dokumenttitel (Info-Dictionary, rein informativ). */
  title?: string;
  /** Kleine Fußzeile auf jeder Seite (z. B. „lokal erstellt“). */
  footer?: string;
}

/** A4 in PostScript-Punkten (1 pt = 1/72 Zoll). */
const PAGE_W = 595;
const PAGE_H = 842;
const MARGIN = 56;
const CONTENT_W = PAGE_W - 2 * MARGIN;

/** Schriftgrößen. */
const SIZE_BODY = 11;
const SIZE_H1 = 19;
const SIZE_H2 = 14;
const SIZE_H3 = 12;
const SIZE_FOOTER = 8;
const LEADING_FACTOR = 1.4;

/** Fontschlüssel im Ressourcen-Dictionary. */
const FONT_REGULAR = 'F1';
const FONT_BOLD = 'F2';

/**
 * WinAnsi-Glyphenbreiten von Helvetica in 1/1000 em. Vollständig für ASCII
 * (0x20–0x7E, die offiziellen AFM-Werte); für alles Übrige eine
 * konservative Voreinstellung (556), damit der Wortumbruch eher zu früh als zu
 * spät bricht (nie über den Rand hinaus).
 */
const HELVETICA_WIDTHS: Readonly<Record<number, number>> = {
  32: 278,
  33: 278,
  34: 355,
  35: 556,
  36: 556,
  37: 889,
  38: 667,
  39: 191,
  40: 333,
  41: 333,
  42: 389,
  43: 584,
  44: 278,
  45: 333,
  46: 278,
  47: 278,
  48: 556,
  49: 556,
  50: 556,
  51: 556,
  52: 556,
  53: 556,
  54: 556,
  55: 556,
  56: 556,
  57: 556,
  58: 278,
  59: 278,
  60: 584,
  61: 584,
  62: 584,
  63: 556,
  64: 1015,
  65: 667,
  66: 667,
  67: 722,
  68: 722,
  69: 667,
  70: 611,
  71: 778,
  72: 722,
  73: 278,
  74: 500,
  75: 667,
  76: 556,
  77: 833,
  78: 722,
  79: 778,
  80: 667,
  81: 778,
  82: 722,
  83: 667,
  84: 611,
  85: 722,
  86: 667,
  87: 944,
  88: 667,
  89: 667,
  90: 611,
  91: 278,
  92: 278,
  93: 278,
  94: 469,
  95: 556,
  96: 333,
  97: 556,
  98: 556,
  99: 500,
  100: 556,
  101: 556,
  102: 278,
  103: 556,
  104: 556,
  105: 222,
  106: 222,
  107: 500,
  108: 222,
  109: 833,
  110: 556,
  111: 556,
  112: 556,
  113: 556,
  114: 333,
  115: 500,
  116: 278,
  117: 556,
  118: 500,
  119: 722,
  120: 500,
  121: 500,
  122: 500,
  123: 334,
  124: 260,
  125: 334,
  126: 584,
};
const DEFAULT_WIDTH = 556;

/**
 * Zuordnung Unicode-Codepoint → WinAnsi-Byte für Zeichen, die NICHT einfach
 * ihrem Codepoint entsprechen (der 0x80–0x9F-Bereich von WinAnsi sowie einige
 * typografische Zeichen). Latin-1-Zeichen (0xA0–0xFF) entsprechen ihrem
 * Codepoint direkt und stehen daher NICHT in dieser Tabelle.
 */
const WINANSI_SPECIAL: Readonly<Record<number, number>> = {
  0x20ac: 0x80,
  0x201a: 0x82,
  0x0192: 0x83,
  0x201e: 0x84,
  0x2026: 0x85,
  0x2020: 0x86,
  0x2021: 0x87,
  0x02c6: 0x88,
  0x2030: 0x89,
  0x0160: 0x8a,
  0x2039: 0x8b,
  0x0152: 0x8c,
  0x017d: 0x8e,
  0x2018: 0x91,
  0x2019: 0x92,
  0x201c: 0x93,
  0x201d: 0x94,
  0x2022: 0x95,
  0x2013: 0x96,
  0x2014: 0x97,
  0x02dc: 0x98,
  0x2122: 0x99,
  0x0161: 0x9a,
  0x203a: 0x9b,
  0x0153: 0x9c,
  0x017e: 0x9e,
  0x0178: 0x9f,
};

/** Ersatzzeichen für nicht abbildbare Codepoints. */
const FALLBACK_BYTE = 0x3f; // '?'

/**
 * Bildet einen String auf WinAnsi-Bytes ab (siehe Modulkopf). Nicht abbildbare
 * Zeichen werden zu „?“. Rückgabe: ein Byte-Array (0–255).
 */
export function toWinAnsi(text: string): number[] {
  const out: number[] = [];
  for (const zeichen of text) {
    const cp = zeichen.codePointAt(0) ?? FALLBACK_BYTE;
    if (cp <= 0x7f) {
      out.push(cp);
    } else if (cp >= 0xa0 && cp <= 0xff) {
      out.push(cp);
    } else if (WINANSI_SPECIAL[cp] !== undefined) {
      out.push(WINANSI_SPECIAL[cp] as number);
    } else {
      out.push(FALLBACK_BYTE);
    }
  }
  return out;
}

/** Breite eines bereits WinAnsi-kodierten Byte-Arrays in Punkten. */
function measureBytes(bytes: readonly number[], fontSize: number): number {
  let summe = 0;
  for (const b of bytes) {
    summe += (HELVETICA_WIDTHS[b] ?? DEFAULT_WIDTH) * fontSize;
  }
  return summe / 1000;
}

/** Breite eines Strings in Punkten (nach WinAnsi-Abbildung). */
export function measureText(text: string, fontSize: number): number {
  return measureBytes(toWinAnsi(text), fontSize);
}

/**
 * Bricht Text auf `maxWidth` um. Wörter werden an Leerzeichen getrennt; ein
 * einzelnes zu langes Wort wird hart (zeichenweise) umbrochen, damit nie etwas
 * über den Rand ragt. Linear in der Textlänge.
 */
export function wrapText(text: string, fontSize: number, maxWidth: number): string[] {
  const zeilen: string[] = [];
  const absaetze = text.split('\n');
  for (const absatz of absaetze) {
    const woerter = absatz.split(' ');
    let aktuell = '';
    for (const wort of woerter) {
      const kandidat = aktuell === '' ? wort : `${aktuell} ${wort}`;
      if (measureText(kandidat, fontSize) <= maxWidth) {
        aktuell = kandidat;
        continue;
      }
      // Kandidat passt nicht mehr. Zuerst das bereits Angesammelte abschließen.
      if (aktuell !== '') {
        zeilen.push(aktuell);
        aktuell = '';
      }
      // Passt das (nun allein stehende) Wort in eine leere Zeile, beginnt es die
      // nächste Zeile. Ist es SELBST breiter als die Zeile, wird es zeichenweise
      // hart umbrochen — unabhängig davon, ob es am Zeilenanfang stand oder
      // einem anderen Wort folgte (sonst ragte es über den Rand). Linear.
      if (measureText(wort, fontSize) <= maxWidth) {
        aktuell = wort;
        continue;
      }
      let stueck = '';
      for (const zeichen of wort) {
        if (measureText(stueck + zeichen, fontSize) <= maxWidth || stueck === '') {
          stueck += zeichen;
        } else {
          zeilen.push(stueck);
          stueck = zeichen;
        }
      }
      aktuell = stueck;
    }
    zeilen.push(aktuell);
  }
  return zeilen;
}

/**
 * Escapt WinAnsi-Bytes zu einem PDF-String-Literal-Inhalt (ohne die
 * umschließenden Klammern). `\`, `(`, `)` werden escaped, Steuerzeichen als
 * Oktal-Escape — so kann kein Inhalt die PDF-Syntax verlassen.
 */
function pdfStringLiteral(bytes: readonly number[]): string {
  let s = '';
  for (const b of bytes) {
    if (b === 0x5c) s += '\\\\';
    else if (b === 0x28) s += '\\(';
    else if (b === 0x29) s += '\\)';
    else if (b < 0x20) s += `\\${b.toString(8).padStart(3, '0')}`;
    else s += String.fromCharCode(b);
  }
  return s;
}

/** Ein Zeichenbefehl im Content-Stream einer Seite. */
type Op = string;

/** Sammelt Content-Operationen einer einzelnen Seite. */
class Page {
  readonly ops: Op[] = [];

  /** Zeichnet eine Textzeile; `baselineTop` ist der Abstand der Grundlinie vom Seitenoberrand. */
  text(x: number, baselineTop: number, size: number, font: string, wert: string): void {
    const literal = pdfStringLiteral(toWinAnsi(wert));
    const y = PAGE_H - baselineTop;
    this.ops.push(
      `BT /${font} ${size} Tf 1 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)} Tm (${literal}) Tj ET`,
    );
  }

  /** Zeichnet eine waagerechte Linie (grau) von x1 nach x2 auf Höhe `top` von oben. */
  hline(x1: number, x2: number, top: number, gray = 0.6): void {
    const y = PAGE_H - top;
    this.ops.push(
      `${gray} G 0.6 w ${x1.toFixed(2)} ${y.toFixed(2)} m ${x2.toFixed(2)} ${y.toFixed(2)} l S`,
    );
  }

  /** Zeichnet eine senkrechte Linie (grau) von top1 nach top2 auf x. */
  vline(x: number, top1: number, top2: number, gray = 0.75): void {
    const y1 = PAGE_H - top1;
    const y2 = PAGE_H - top2;
    this.ops.push(
      `${gray} G 0.6 w ${x.toFixed(2)} ${y1.toFixed(2)} m ${x.toFixed(2)} ${y2.toFixed(2)} l S`,
    );
  }

  /** Füllt ein Rechteck (für Tabellenkopf-Schattierung). */
  fillRect(x: number, top: number, w: number, h: number, gray = 0.9): void {
    const y = PAGE_H - top - h;
    this.ops.push(
      `${gray} ${gray} ${gray} rg ${x.toFixed(2)} ${y.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re f 0 0 0 rg`,
    );
  }

  /** Fertiger Content-Stream als Bytes. */
  toBuffer(): Buffer {
    return Buffer.from(this.ops.join('\n'), 'latin1');
  }
}

/** Layout-Zustand über mehrere Seiten hinweg. */
class Layout {
  readonly pages: Page[] = [];
  current: Page;
  /** Aktueller Abstand vom Seitenoberrand (nächste Grundlinie liegt darunter). */
  y = MARGIN;

  constructor(private readonly footer?: string) {
    this.current = this.neueSeite();
  }

  private neueSeite(): Page {
    const p = new Page();
    this.pages.push(p);
    this.y = MARGIN;
    if (this.footer !== undefined && this.footer !== '') {
      p.text(MARGIN, PAGE_H - MARGIN + 14, SIZE_FOOTER, FONT_REGULAR, this.footer);
    }
    return p;
  }

  /** Stellt sicher, dass `hoehe` Punkte Platz sind; sonst Seitenumbruch. */
  ensure(hoehe: number): void {
    if (this.y + hoehe > PAGE_H - MARGIN) {
      this.current = this.neueSeite();
    }
  }

  /** Fügt einen vertikalen Abstand ein. */
  spacer(h: number): void {
    this.y += h;
  }

  /** Schreibt umbrochene Textzeilen mit gegebener Größe/Font. */
  writeLines(text: string, size: number, font: string, x = MARGIN, maxWidth = CONTENT_W): void {
    const leading = size * LEADING_FACTOR;
    for (const zeile of wrapText(text, size, maxWidth)) {
      this.ensure(leading);
      this.y += leading;
      this.current.text(x, this.y - size * 0.25, size, font, zeile);
    }
  }
}

/** Rendert einen Aufzählungspunkt (Bullet + eingerückter, umbrochener Text). */
function renderBullet(layout: Layout, text: string): void {
  const size = SIZE_BODY;
  const leading = size * LEADING_FACTOR;
  const einzug = 16;
  const zeilen = wrapText(text, size, CONTENT_W - einzug);
  zeilen.forEach((zeile, i) => {
    layout.ensure(leading);
    layout.y += leading;
    if (i === 0) {
      layout.current.text(MARGIN, layout.y - size * 0.25, size, FONT_REGULAR, '•');
    }
    layout.current.text(MARGIN + einzug, layout.y - size * 0.25, size, FONT_REGULAR, zeile);
  });
}

/** Rendert eine einfache Tabelle mit Kopfzeile, Gitter und Seitenumbruch. */
function renderTable(
  layout: Layout,
  headers: string[],
  rows: string[][],
  weights: readonly number[] = [],
): void {
  const spalten = headers.length;
  if (spalten === 0) {
    return;
  }
  const size = SIZE_BODY;
  const leading = size * LEADING_FACTOR;
  const pad = 4;
  const gewichte = headers.map((_, i) => weights[i] ?? 1);
  const summe = gewichte.reduce((a, b) => a + b, 0);
  const breiten = gewichte.map((g) => (CONTENT_W * g) / summe);
  // Linke Kante jeder Spalte, dazu die rechte Kante der Tabelle.
  const kanten = [MARGIN];
  for (const breite of breiten) kanten.push((kanten.at(-1) ?? MARGIN) + breite);

  /** Zerlegt eine Zeile in umbrochene Zellen und liefert Zellen + Zeilenhöhe. */
  const vorbereiten = (zellen: string[]): { lines: string[][]; hoehe: number } => {
    const lines = breiten.map((breite, i) => wrapText(zellen[i] ?? '', size, breite - 2 * pad));
    const maxZeilen = Math.max(1, ...lines.map((l) => l.length));
    return { lines, hoehe: maxZeilen * leading + 2 * pad };
  };

  const zeichneZeile = (zellen: string[], fett: boolean, kopf: boolean): void => {
    const { lines, hoehe } = vorbereiten(zellen);
    layout.ensure(hoehe);
    const oben = layout.y;
    if (kopf) {
      layout.current.fillRect(MARGIN, oben, CONTENT_W, hoehe, 0.9);
    }
    for (let c = 0; c < spalten; c += 1) {
      const x = (kanten[c] ?? MARGIN) + pad;
      const zellzeilen = lines[c] ?? [];
      zellzeilen.forEach((zl, i) => {
        const baseline = oben + pad + (i + 1) * leading - size * 0.3;
        layout.current.text(x, baseline, size, fett ? FONT_BOLD : FONT_REGULAR, zl);
      });
    }
    // Gitter: obere Linie, Spaltentrenner, untere Linie.
    layout.current.hline(MARGIN, MARGIN + CONTENT_W, oben, 0.75);
    layout.current.hline(MARGIN, MARGIN + CONTENT_W, oben + hoehe, 0.75);
    for (const x of kanten) {
      layout.current.vline(x, oben, oben + hoehe, 0.75);
    }
    layout.y = oben + hoehe;
  };

  zeichneZeile(headers, true, true);
  for (const row of rows) {
    zeichneZeile(row, false, false);
  }
}

/** Rendert einen einzelnen Block in das Layout. */
function renderBlock(layout: Layout, block: PdfBlock): void {
  switch (block.type) {
    case 'heading': {
      const size = block.level === 1 ? SIZE_H1 : block.level === 3 ? SIZE_H3 : SIZE_H2;
      layout.spacer(size * 0.6);
      layout.writeLines(block.text, size, FONT_BOLD);
      layout.spacer(size * 0.2);
      break;
    }
    case 'paragraph':
      layout.writeLines(block.text, SIZE_BODY, FONT_REGULAR);
      layout.spacer(SIZE_BODY * 0.4);
      break;
    case 'bullet':
      renderBullet(layout, block.text);
      break;
    case 'spacer':
      layout.spacer(block.height ?? SIZE_BODY);
      break;
    case 'rule':
      layout.ensure(8);
      layout.y += 6;
      layout.current.hline(MARGIN, MARGIN + CONTENT_W, layout.y, 0.6);
      layout.y += 4;
      break;
    case 'table':
      layout.spacer(4);
      renderTable(layout, block.headers, block.rows, block.weights);
      layout.spacer(SIZE_BODY * 0.4);
      break;
  }
}

/** Serialisiert die PDF-Objekte mit korrekter xref-Tabelle und Trailer. */
function serialize(objekte: Buffer[], catalogNum: number, infoNum: number | null): Buffer {
  const header = Buffer.from('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n', 'latin1');
  const teile: Buffer[] = [header];
  const offsets: number[] = [];
  let position = header.length;

  objekte.forEach((obj, i) => {
    offsets[i] = position;
    const nummer = i + 1;
    const kopf = Buffer.from(`${nummer} 0 obj\n`, 'latin1');
    const fuss = Buffer.from('\nendobj\n', 'latin1');
    const gesamt = Buffer.concat([kopf, obj, fuss]);
    teile.push(gesamt);
    position += gesamt.length;
  });

  const anzahl = objekte.length;
  const xrefStart = position;
  const xrefZeilen: string[] = [`xref`, `0 ${anzahl + 1}`, `0000000000 65535 f `];
  for (let i = 0; i < anzahl; i += 1) {
    xrefZeilen.push(`${String(offsets[i]).padStart(10, '0')} 00000 n `);
  }
  const trailer =
    `trailer\n<< /Size ${anzahl + 1} /Root ${catalogNum} 0 R` +
    (infoNum !== null ? ` /Info ${infoNum} 0 R` : '') +
    ` >>\nstartxref\n${xrefStart}\n%%EOF\n`;
  teile.push(Buffer.from(`${xrefZeilen.join('\n')}\n${trailer}`, 'latin1'));

  return Buffer.concat(teile);
}

/**
 * Rendert Blöcke zu einem validen PDF-Buffer. Deterministisch (kein Date.now):
 * gleiche Blöcke → byte-identisches PDF.
 */
export function renderPdf(blocks: readonly PdfBlock[], options: PdfOptions = {}): Buffer {
  const layout = new Layout(options.footer);
  for (const block of blocks) {
    renderBlock(layout, block);
  }
  // Mindestens eine Seite.
  if (layout.pages.length === 0) {
    layout.pages.push(new Page());
  }

  // Objekt-Nummerierung:
  //   1 = Catalog, 2 = Pages, 3 = Font F1, 4 = Font F2,
  //   dann je Seite: Contents-Stream + Page-Objekt,
  //   optional: Info-Dictionary am Ende.
  const seiten = layout.pages;
  const anzahlSeiten = seiten.length;
  const CATALOG = 1;
  const PAGES = 2;
  const FONT_F1 = 3;
  const FONT_F2 = 4;
  const ersteSeitenObj = 5;

  const objekte: Buffer[] = [];
  const kids: number[] = [];
  for (let i = 0; i < anzahlSeiten; i += 1) {
    kids.push(ersteSeitenObj + i * 2 + 1);
  }

  objekte[CATALOG - 1] = Buffer.from(`<< /Type /Catalog /Pages ${PAGES} 0 R >>`, 'latin1');
  objekte[PAGES - 1] = Buffer.from(
    `<< /Type /Pages /Kids [${kids.map((k) => `${k} 0 R`).join(' ')}] /Count ${anzahlSeiten} >>`,
    'latin1',
  );
  objekte[FONT_F1 - 1] = Buffer.from(
    `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>`,
    'latin1',
  );
  objekte[FONT_F2 - 1] = Buffer.from(
    `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>`,
    'latin1',
  );

  seiten.forEach((seite, i) => {
    const contentsNum = ersteSeitenObj + i * 2;
    const pageNum = contentsNum + 1;
    const stream = seite.toBuffer();
    const streamObj = Buffer.concat([
      Buffer.from(`<< /Length ${stream.length} >>\nstream\n`, 'latin1'),
      stream,
      Buffer.from('\nendstream', 'latin1'),
    ]);
    objekte[contentsNum - 1] = streamObj;
    objekte[pageNum - 1] = Buffer.from(
      `<< /Type /Page /Parent ${PAGES} 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] ` +
        `/Resources << /Font << /${FONT_REGULAR} ${FONT_F1} 0 R /${FONT_BOLD} ${FONT_F2} 0 R >> >> ` +
        `/Contents ${contentsNum} 0 R >>`,
      'latin1',
    );
  });

  let infoNum: number | null = null;
  if (options.title !== undefined) {
    infoNum = objekte.length + 1;
    const titel = pdfStringLiteral(toWinAnsi(options.title));
    objekte[infoNum - 1] = Buffer.from(`<< /Title (${titel}) /Producer (AuditWall) >>`, 'latin1');
  }

  return serialize(objekte, CATALOG, infoNum);
}
