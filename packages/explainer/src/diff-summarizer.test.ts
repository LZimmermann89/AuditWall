import { describe, expect, it } from 'vitest';

import { SENSITIVE_PATH_MARKERS, summarizeDiff } from './diff-summarizer.js';

/** Realistischer Mehrdateien-Diff inkl. Umbenennung (git-diff-Format). */
const MULTI_FILE_DIFF = [
  'diff --git a/src/auth/login.ts b/src/auth/login.ts',
  'index 3f9a2b1..8c4d5e6 100644',
  '--- a/src/auth/login.ts',
  '+++ b/src/auth/login.ts',
  '@@ -10,7 +10,9 @@ export function anmelden(): void {',
  ' const sitzung = erzeugeSitzung();',
  '-const token = altesToken();',
  '+const token = neuesToken();',
  '+pruefe(token);',
  '+haerten(sitzung);',
  ' return sitzung;',
  '@@ -30,3 +32,2 @@',
  '-aufraeumenAlt();',
  '-aufraeumenLegacy();',
  '+aufraeumen();',
  'diff --git a/docs/anleitung-alt.md b/docs/anleitung.md',
  'similarity index 90%',
  'rename from docs/anleitung-alt.md',
  'rename to docs/anleitung.md',
  'index 1234567..89abcde 100644',
  '--- a/docs/anleitung-alt.md',
  '+++ b/docs/anleitung.md',
  '@@ -1,2 +1,2 @@',
  '-# Alte Anleitung',
  '+# Anleitung',
  'diff --git a/src/utils/format.ts b/src/utils/format.ts',
  'index aaa1111..bbb2222 100644',
  '--- a/src/utils/format.ts',
  '+++ b/src/utils/format.ts',
  '@@ -1,1 +1,2 @@',
  ' export const x = 1;',
  '+export const y = 2;',
].join('\n');

describe('summarizeDiff', () => {
  it('parst einen Mehrdateien-Diff mit korrekten Zeilenzahlen', () => {
    const result = summarizeDiff(MULTI_FILE_DIFF);
    expect(result.files).toHaveLength(3);

    const [authDatei, umbenannt, utilsDatei] = result.files;
    expect(authDatei?.path).toBe('src/auth/login.ts');
    expect(authDatei?.additions).toBe(4);
    expect(authDatei?.deletions).toBe(3);

    expect(utilsDatei?.path).toBe('src/utils/format.ts');
    expect(utilsDatei?.additions).toBe(1);
    expect(utilsDatei?.deletions).toBe(0);

    expect(umbenannt?.additions).toBe(1);
    expect(umbenannt?.deletions).toBe(1);

    expect(result.totalAdditions).toBe(6);
    expect(result.totalDeletions).toBe(4);
  });

  it('erkennt Umbenennungen (rename from/to)', () => {
    const result = summarizeDiff(MULTI_FILE_DIFF);
    const umbenannt = result.files[1];
    expect(umbenannt?.path).toBe('docs/anleitung.md');
    expect(umbenannt?.renamed_from).toBe('docs/anleitung-alt.md');
    expect(result.summary).toContain('davon 1 umbenannt');
  });

  it('liefert einen deutschen Zusammenfassungssatz', () => {
    const result = summarizeDiff(MULTI_FILE_DIFF);
    expect(result.summary).toBe('3 Dateien geändert (+6/-4 Zeilen, davon 1 umbenannt).');
  });

  it('markiert sensible Pfade (auth) und erzeugt einen Hinweis', () => {
    const result = summarizeDiff(MULTI_FILE_DIFF);
    expect(result.files[0]?.sensitive).toBe(true);
    expect(result.files[1]?.sensitive).toBe(false);
    expect(result.files[2]?.sensitive).toBe(false);
    expect(result.hint).toContain('sensible Bereiche');
    expect(result.hint).toContain('auth');
    expect(result.hint).toContain('„src/auth/login.ts“');
  });

  it.each(SENSITIVE_PATH_MARKERS)('erkennt den sensiblen Marker „%s“ im Pfad', (marker) => {
    const diff = [
      `diff --git a/src/${marker}/modul.ts b/src/${marker}/modul.ts`,
      'index aaa..bbb 100644',
      `--- a/src/${marker}/modul.ts`,
      `+++ b/src/${marker}/modul.ts`,
      '@@ -1,1 +1,1 @@',
      '-alt',
      '+neu',
    ].join('\n');
    const result = summarizeDiff(diff);
    expect(result.files[0]?.sensitive).toBe(true);
    expect(result.hint).toContain(marker);
  });

  it('markiert unauffällige Pfade nicht als sensibel (kein Hinweis)', () => {
    const diff = [
      'diff --git a/src/utils/datum.ts b/src/utils/datum.ts',
      '--- a/src/utils/datum.ts',
      '+++ b/src/utils/datum.ts',
      '@@ -1,1 +1,1 @@',
      '-alt',
      '+neu',
    ].join('\n');
    const result = summarizeDiff(diff);
    expect(result.files[0]?.sensitive).toBe(false);
    expect(result.hint).toBeUndefined();
  });

  it('behandelt neue Dateien (--- /dev/null)', () => {
    const diff = [
      'diff --git a/payment/kasse.ts b/payment/kasse.ts',
      'new file mode 100644',
      'index 0000000..e69de29',
      '--- /dev/null',
      '+++ b/payment/kasse.ts',
      '@@ -0,0 +1,2 @@',
      '+export const gebuehr = 1;',
      '+export const steuer = 2;',
    ].join('\n');
    const result = summarizeDiff(diff);
    expect(result.files).toHaveLength(1);
    expect(result.files[0]?.path).toBe('payment/kasse.ts');
    expect(result.files[0]?.additions).toBe(2);
    expect(result.files[0]?.deletions).toBe(0);
    expect(result.files[0]?.sensitive).toBe(true);
  });

  it('behandelt gelöschte Dateien (+++ /dev/null)', () => {
    const diff = [
      'diff --git a/legal/impressum.md b/legal/impressum.md',
      'deleted file mode 100644',
      'index e69de29..0000000',
      '--- a/legal/impressum.md',
      '+++ /dev/null',
      '@@ -1,1 +0,0 @@',
      '-alt',
    ].join('\n');
    const result = summarizeDiff(diff);
    expect(result.files).toHaveLength(1);
    expect(result.files[0]?.path).toBe('legal/impressum.md');
    expect(result.files[0]?.additions).toBe(0);
    expect(result.files[0]?.deletions).toBe(1);
    expect(result.files[0]?.sensitive).toBe(true);
  });

  it('unterstützt headerlose Diffs (nur ---/+++-Zeilen)', () => {
    const diff = [
      '--- a/eine.txt',
      '+++ b/eine.txt',
      '@@ -1,1 +1,1 @@',
      '-alt',
      '+neu',
      '--- a/zwei.txt',
      '+++ b/zwei.txt',
      '@@ -1,0 +1,1 @@',
      '+dazu',
    ].join('\n');
    const result = summarizeDiff(diff);
    expect(result.files).toHaveLength(2);
    expect(result.files[0]?.path).toBe('eine.txt');
    expect(result.files[1]?.path).toBe('zwei.txt');
    expect(result.files[1]?.additions).toBe(1);
  });

  it('liefert für leere Eingaben ein ehrliches Ergebnis', () => {
    const result = summarizeDiff('');
    expect(result.files).toEqual([]);
    expect(result.totalAdditions).toBe(0);
    expect(result.totalDeletions).toBe(0);
    expect(result.summary).toBe('Der Diff enthält keine erkennbaren Dateiänderungen.');
    expect(result.hint).toBeUndefined();
  });

  it('nutzt Singular bei genau einer Datei', () => {
    const diff = [
      'diff --git a/eine.txt b/eine.txt',
      '--- a/eine.txt',
      '+++ b/eine.txt',
      '@@ -1,1 +1,1 @@',
      '-alt',
      '+neu',
    ].join('\n');
    expect(summarizeDiff(diff).summary).toBe('1 Datei geändert (+1/-1 Zeilen).');
  });
});
