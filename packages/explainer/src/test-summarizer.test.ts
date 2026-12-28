import { describe, expect, it } from 'vitest';

import { summarizeTestOutput } from './test-summarizer.js';

const VITEST_OK = [
  ' RUN  v4.1.9 /repo',
  '',
  ' ✓ src/beispiel.test.ts (12 tests) 30ms',
  '',
  ' Test Files  2 passed (2)',
  '      Tests  12 passed (12)',
  '   Start at  10:12:31',
  '   Duration  1.02s',
].join('\n');

const VITEST_FAIL = [
  ' ✓ src/a.test.ts (10 tests) 30ms',
  ' ✗ src/b.test.ts (2 tests | 2 failed) 45ms',
  '',
  ' Test Files  1 failed | 1 passed (2)',
  '      Tests  2 failed | 10 passed (12)',
  '   Duration  1.10s',
].join('\n');

const JEST_OUTPUT = [
  'Test Suites: 1 failed, 3 passed, 4 total',
  'Tests:       1 failed, 2 skipped, 25 passed, 28 total',
  'Snapshots:   0 total',
  'Time:        2.512 s',
].join('\n');

const PYTEST_OUTPUT = [
  '============================= test session starts ==============================',
  'collected 13 items',
  '',
  'tests/test_api.py .....F.......                                          [100%]',
  '',
  '========================= 1 failed, 12 passed in 0.53s =========================',
].join('\n');

const GO_VERBOSE = [
  '=== RUN   TestFoo',
  '--- PASS: TestFoo (0.00s)',
  '=== RUN   TestBar',
  '--- FAIL: TestBar (0.01s)',
  'FAIL',
  'FAIL\texample.com/paket\t0.015s',
].join('\n');

describe('summarizeTestOutput', () => {
  it('erkennt Vitest (alles bestanden)', () => {
    const result = summarizeTestOutput(VITEST_OK, 0);
    expect(result.framework).toBe('vitest');
    expect(result.passed).toBe(12);
    expect(result.failed).toBeUndefined();
    expect(result.summary).toBe('12 Tests bestanden');
  });

  it('erkennt Vitest mit Fehlschlägen und zählt die Tests-Zeile (nicht Test Files)', () => {
    const result = summarizeTestOutput(VITEST_FAIL, 1);
    expect(result.framework).toBe('vitest');
    expect(result.passed).toBe(10);
    expect(result.failed).toBe(2);
    expect(result.summary).toBe('10 Tests bestanden, 2 fehlgeschlagen');
  });

  it('erkennt Jest inkl. übersprungener Tests', () => {
    const result = summarizeTestOutput(JEST_OUTPUT, 1);
    expect(result.framework).toBe('jest');
    expect(result.passed).toBe(25);
    expect(result.failed).toBe(1);
    expect(result.skipped).toBe(2);
    expect(result.summary).toBe('25 Tests bestanden, 1 fehlgeschlagen, 2 übersprungen');
  });

  it('erkennt pytest', () => {
    const result = summarizeTestOutput(PYTEST_OUTPUT, 1);
    expect(result.framework).toBe('pytest');
    expect(result.passed).toBe(12);
    expect(result.failed).toBe(1);
    expect(result.summary).toBe('12 Tests bestanden, 1 fehlgeschlagen');
  });

  it('erkennt pytest im Quiet-Modus (ohne = Dekoration)', () => {
    const result = summarizeTestOutput('13 passed in 0.42s\n', 0);
    expect(result.framework).toBe('pytest');
    expect(result.passed).toBe(13);
    expect(result.summary).toBe('13 Tests bestanden');
  });

  it('erkennt go test (verbose) und zählt PASS/FAIL-Zeilen', () => {
    const result = summarizeTestOutput(GO_VERBOSE, 1);
    expect(result.framework).toBe('go');
    expect(result.passed).toBe(1);
    expect(result.failed).toBe(1);
    expect(result.summary).toBe('1 Test bestanden, 1 fehlgeschlagen');
  });

  it('erkennt go test (nicht verbose, ok)', () => {
    const result = summarizeTestOutput('ok  \texample.com/paket\t0.512s\n', 0);
    expect(result.framework).toBe('go');
    expect(result.passed).toBeUndefined();
    expect(result.summary).toContain('erfolgreich (ok)');
  });

  it('erkennt go test (nicht verbose, FAIL)', () => {
    const result = summarizeTestOutput('FAIL\texample.com/paket [build failed]\n', 2);
    expect(result.framework).toBe('go');
    expect(result.summary).toContain('fehlgeschlagen (FAIL)');
  });

  it('erkennt generisches PASS/FAIL', () => {
    expect(summarizeTestOutput('ALLE CHECKS: PASS\n', 0)).toMatchObject({
      framework: 'generic',
      summary: 'Testlauf laut Ausgabe bestanden (PASS in der Ausgabe)',
    });
    expect(summarizeTestOutput('irgendwas FAILED\n', 1)).toMatchObject({
      framework: 'generic',
      summary: 'Testlauf laut Ausgabe fehlgeschlagen (FAIL in der Ausgabe)',
    });
  });

  it('erkennt generische Zählungen ohne Framework-Banner („12 passed, 1 failed")', () => {
    expect(summarizeTestOutput('12 passed, 1 failed\n', 1)).toMatchObject({
      framework: 'generic',
      passed: 12,
      failed: 1,
      summary: '12 Tests bestanden, 1 fehlgeschlagen',
    });
  });

  it('generische Zählung ist case-insensitiv und versteht „Tests Passed"', () => {
    expect(summarizeTestOutput('7 Tests Passed, 2 Skipped\n', 0)).toMatchObject({
      framework: 'generic',
      passed: 7,
      skipped: 2,
      summary: '7 Tests bestanden, 2 übersprungen',
    });
    expect(summarizeTestOutput('3 FAILED\n', 1)).toMatchObject({
      framework: 'generic',
      failed: 3,
      summary: '3 Tests fehlgeschlagen',
    });
  });

  it('ist bei unbekannter Ausgabe ehrlich (mit Exit-Code)', () => {
    const result = summarizeTestOutput('Kompilierung abgeschlossen.\n', 2);
    expect(result.framework).toBeUndefined();
    expect(result.passed).toBeUndefined();
    expect(result.summary).toBe('Testausgabe nicht eindeutig interpretierbar (Exit-Code 2)');
  });

  it('ist bei unbekannter Ausgabe ehrlich (ohne Exit-Code)', () => {
    const result = summarizeTestOutput('');
    expect(result.summary).toBe(
      'Testausgabe nicht eindeutig interpretierbar (Exit-Code unbekannt)',
    );
  });

  it('erfindet keine Zahlen, wenn die Framework-Zeile unvollständig ist', () => {
    const result = summarizeTestOutput(' Test Files  1 passed (1)\n', 0);
    expect(result.framework).toBe('vitest');
    expect(result.passed).toBeUndefined();
    expect(result.summary).toContain('nicht eindeutig interpretierbar');
  });
});
