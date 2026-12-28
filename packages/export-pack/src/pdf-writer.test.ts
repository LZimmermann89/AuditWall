import { describe, expect, it } from 'vitest';

import { renderPdf, measureText, wrapText, toWinAnsi, type PdfBlock } from './pdf-writer.js';

/** Liest die xref-Startadresse aus einem PDF und liefert das Wort dort. */
function xrefTargetWord(pdf: Buffer): string {
  const text = pdf.toString('latin1');
  const idx = text.lastIndexOf('startxref');
  const rest = text.slice(idx + 'startxref'.length).trim();
  const offset = parseInt(rest.split(/\s+/)[0] as string, 10);
  return pdf.toString('latin1', offset, offset + 4);
}

const BEISPIEL: PdfBlock[] = [
  { type: 'heading', text: 'Management-Report', level: 1 },
  { type: 'paragraph', text: 'Ein Absatz mit Umlauten: äöü ß und Anführungszeichen „Test“.' },
  { type: 'heading', text: 'Executive Summary', level: 2 },
  { type: 'bullet', text: 'Erster Punkt der Empfehlungen.' },
  {
    type: 'table',
    headers: ['Feld', 'Wert'],
    rows: [
      ['A', '1'],
      ['B', '2'],
    ],
  },
  { type: 'rule' },
];

describe('renderPdf: strukturelle Validität', () => {
  it('beginnt mit %PDF und endet mit %%EOF', () => {
    const pdf = renderPdf(BEISPIEL, { title: 'Test' });
    expect(pdf.toString('latin1', 0, 5)).toBe('%PDF-');
    expect(pdf.toString('latin1').trimEnd().endsWith('%%EOF')).toBe(true);
  });

  it('enthält eine xref-Tabelle und einen Trailer mit /Root', () => {
    const pdf = renderPdf(BEISPIEL);
    const text = pdf.toString('latin1');
    expect(text).toContain('\nxref\n');
    expect(text).toContain('trailer');
    expect(text).toMatch(/\/Root \d+ 0 R/);
    expect(text).toContain('startxref');
  });

  it('die startxref-Adresse zeigt exakt auf die xref-Tabelle', () => {
    const pdf = renderPdf(BEISPIEL);
    expect(xrefTargetWord(pdf)).toBe('xref');
  });

  it('bettet die Standardfonts Helvetica und Helvetica-Bold ohne Embedding ein', () => {
    const text = renderPdf(BEISPIEL).toString('latin1');
    expect(text).toContain('/BaseFont /Helvetica');
    expect(text).toContain('/BaseFont /Helvetica-Bold');
    expect(text).toContain('/Encoding /WinAnsiEncoding');
    // Kein eingebetteter Fontstream.
    expect(text).not.toContain('/FontFile');
  });

  it('enthält die Kerntexte im Content-Stream', () => {
    const text = renderPdf(BEISPIEL).toString('latin1');
    expect(text).toContain('Management-Report');
    expect(text).toContain('Executive Summary');
  });

  it('ist deterministisch (kein Date.now): zweimal rendern → identische Bytes', () => {
    const a = renderPdf(BEISPIEL, { title: 'Test' });
    const b = renderPdf(BEISPIEL, { title: 'Test' });
    expect(Buffer.compare(a, b)).toBe(0);
  });

  it('bricht bei viel Inhalt auf mehrere Seiten um (mehr als ein /Type /Page)', () => {
    const viele: PdfBlock[] = [];
    for (let i = 0; i < 120; i += 1) {
      viele.push({
        type: 'paragraph',
        text: `Absatz Nummer ${i} mit etwas Text zum Füllen der Seite.`,
      });
    }
    const text = renderPdf(viele).toString('latin1');
    const seiten = (text.match(/\/Type \/Page[^s]/g) ?? []).length;
    expect(seiten).toBeGreaterThan(1);
  });

  it('escapt Klammern/Backslash im Text (keine PDF-Syntax-Injektion)', () => {
    const pdf = renderPdf([{ type: 'paragraph', text: 'Klammer ) und ( und \\ Ende' }]);
    const text = pdf.toString('latin1');
    expect(text).toContain('\\)');
    expect(text).toContain('\\(');
    expect(text).toContain('\\\\');
  });
});

describe('renderPdf: Spaltenbreiten', () => {
  /** Linke Kanten der Zellen einer Zeile, abgelesen an den Textpositionen. */
  function kanten(weights?: number[]): number[] {
    const pdf = renderPdf([
      {
        type: 'table',
        headers: ['A', 'B', 'C'],
        rows: [],
        ...(weights !== undefined ? { weights } : {}),
      },
    ]);
    const text = pdf.toString('latin1');
    return ['A', 'B', 'C'].map((zelle) => {
      const treffer = new RegExp(`([\\d.]+) [\\d.]+ T[dm] \\(${zelle}\\) Tj`).exec(text);
      return Number(treffer?.[1]);
    });
  }

  it('teilt ohne Angabe gleichmäßig auf', () => {
    const [a = 0, b = 0, c = 0] = kanten();
    expect(b - a).toBeGreaterThan(50);
    expect(c - b).toBeCloseTo(b - a, 1);
  });

  it('folgt den angegebenen Verhältnissen', () => {
    const [a = 0, b = 0, c = 0] = kanten([1, 3, 1]);
    expect((c - b) / (b - a)).toBeCloseTo(3, 1);
  });
});

describe('toWinAnsi / measureText / wrapText', () => {
  it('bildet Umlaute auf Latin-1-Bytes ab', () => {
    expect(toWinAnsi('ä')).toEqual([0xe4]);
    expect(toWinAnsi('ö')).toEqual([0xf6]);
    expect(toWinAnsi('ü')).toEqual([0xfc]);
    expect(toWinAnsi('ß')).toEqual([0xdf]);
  });

  it('bildet typografische Zeichen auf WinAnsi-Bytes ab', () => {
    expect(toWinAnsi('„')).toEqual([0x84]);
    expect(toWinAnsi('“')).toEqual([0x93]);
    expect(toWinAnsi('”')).toEqual([0x94]);
    expect(toWinAnsi('–')).toEqual([0x96]);
    expect(toWinAnsi('…')).toEqual([0x85]);
  });

  it('ersetzt nicht abbildbare Zeichen durch „?“ (kein Absturz)', () => {
    // Emoji hat keinen WinAnsi-Codepoint.
    expect(toWinAnsi('⚠')).toEqual([0x3f]);
  });

  it('measureText wächst mit der Länge und ist positiv', () => {
    expect(measureText('AAAA', 12)).toBeGreaterThan(measureText('A', 12));
  });

  it('wrapText hält jede Zeile innerhalb der Maximalbreite', () => {
    const text = 'Dies ist ein längerer Satz, der über mehrere Zeilen umgebrochen werden muss.';
    const zeilen = wrapText(text, 11, 120);
    expect(zeilen.length).toBeGreaterThan(1);
    for (const zeile of zeilen) {
      expect(measureText(zeile, 11)).toBeLessThanOrEqual(120 + 0.01);
    }
  });

  it('bricht ein überlanges Einzelwort hart um', () => {
    const zeilen = wrapText('X'.repeat(400), 11, 100);
    expect(zeilen.length).toBeGreaterThan(1);
    for (const zeile of zeilen) {
      expect(measureText(zeile, 11)).toBeLessThanOrEqual(100 + 0.01);
    }
  });

  // Regression: ein überlanges,
  // leerzeichenloses Wort wurde NUR am Zeilenanfang hart umbrochen. Folgte es
  // einem anderen Wort (z. B. „Pfad: /langer/pfad"), ragte es über den Rand.
  it('bricht ein überlanges Wort auch MITTEN in der Zeile hart um', () => {
    const text = 'Pfad: /very/long/absolute/path/that/has/no/spaces/at/all/and/exceeds/column';
    const zeilen = wrapText(text, 11, 200);
    expect(zeilen.length).toBeGreaterThan(1);
    for (const zeile of zeilen) {
      expect(measureText(zeile, 11)).toBeLessThanOrEqual(200 + 0.01);
    }
  });

  it('bleibt bei sehr langer Eingabe linear (kein O(n²))', () => {
    const gross = 'wort '.repeat(50_000);
    const start = Date.now();
    const zeilen = wrapText(gross, 11, 400);
    expect(Date.now() - start).toBeLessThan(2000);
    expect(zeilen.length).toBeGreaterThan(1);
  });
});
