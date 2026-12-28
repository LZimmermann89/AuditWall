/**
 * Test-Result-Summarizer.
 *
 * Parst stdout und Exit-Code eines Testlaufs deterministisch zu einer
 * belegbasierten Aussage wie „12 Tests bestanden, 1 fehlgeschlagen“.
 * Erkannt werden Vitest, Jest, pytest, `go test`, generische Zählungen ohne
 * Framework-Banner („12 passed, 1 failed", case-insensitiv) und generisches
 * PASS/FAIL. Nicht interpretierbare Ausgaben werden als solche benannt.
 */

import type { TestFramework, TestSummary } from './types.js';

/** Erster Treffer `<Zahl> <wort>` innerhalb eines Textes, sonst undefined. */
function extractCount(text: string, word: string): number | undefined {
  const match = new RegExp(String.raw`(\d+)\s+${word}\b`).exec(text);
  const digits = match?.[1];
  return digits === undefined ? undefined : Number.parseInt(digits, 10);
}

/**
 * Wie {@link extractCount}, aber case-insensitiv und mit optionalem
 * „Tests“-Zwischenwort — für Ausgaben ohne Framework-Banner wie
 * „12 passed, 1 failed“ oder „12 Tests Passed“.
 */
function extractCountInsensitive(text: string, word: string): number | undefined {
  const match = new RegExp(String.raw`(\d+)\s+(?:tests?\s+)?${word}\b`, 'i').exec(text);
  const digits = match?.[1];
  return digits === undefined ? undefined : Number.parseInt(digits, 10);
}

/** Formatiert den Exit-Code für Fehlermeldungen und Zusatzangaben. */
function exitCodeLabel(exitCode: number | undefined): string {
  return exitCode === undefined ? 'Exit-Code unbekannt' : `Exit-Code ${exitCode}`;
}

/** Baut den deutschen Zählungssatz, z. B. „12 Tests bestanden, 1 fehlgeschlagen“. */
function renderCounts(
  passed: number | undefined,
  failed: number | undefined,
  skipped: number | undefined,
): string | undefined {
  const parts: string[] = [];
  if (passed !== undefined) {
    parts.push(`${passed} ${passed === 1 ? 'Test' : 'Tests'} bestanden`);
    if (failed !== undefined && failed > 0) {
      parts.push(`${failed} fehlgeschlagen`);
    }
  } else if (failed !== undefined) {
    parts.push(`${failed} ${failed === 1 ? 'Test' : 'Tests'} fehlgeschlagen`);
  }
  if (skipped !== undefined && skipped > 0) {
    parts.push(`${skipped} übersprungen`);
  }
  return parts.length === 0 ? undefined : parts.join(', ');
}

/** Baut das Ergebnisobjekt ohne undefined-Zuweisungen (exactOptionalPropertyTypes). */
function buildSummary(
  framework: TestFramework | undefined,
  passed: number | undefined,
  failed: number | undefined,
  skipped: number | undefined,
  summary: string,
): TestSummary {
  const result: TestSummary = { summary };
  if (framework !== undefined) {
    result.framework = framework;
  }
  if (passed !== undefined) {
    result.passed = passed;
  }
  if (failed !== undefined) {
    result.failed = failed;
  }
  if (skipped !== undefined) {
    result.skipped = skipped;
  }
  return result;
}

/** Zählungs-Ergebnis für ein erkanntes Framework mit Fallback. */
function fromCounts(
  framework: TestFramework,
  line: string,
  exitCode: number | undefined,
): TestSummary {
  const passed = extractCount(line, 'passed');
  const failed = extractCount(line, 'failed');
  const skipped = extractCount(line, 'skipped');
  const counts = renderCounts(passed, failed, skipped);
  const summary =
    counts ??
    `Testausgabe (${framework}) erkannt, Testzahlen nicht eindeutig interpretierbar (${exitCodeLabel(exitCode)})`;
  return buildSummary(framework, passed, failed, skipped, summary);
}

/**
 * Fasst die Ausgabe eines Testlaufs zusammen.
 *
 * @param stdout   stdout-Auszug des Testlaufs (redigiert)
 * @param exitCode Exit-Code des Testlaufs, falls bekannt
 */
export function summarizeTestOutput(stdout: string, exitCode?: number): TestSummary {
  // Vitest: „ Test Files  2 passed (2)“ + „ Tests  12 passed (12)“
  if (/^\s*Test Files\s+/m.test(stdout)) {
    const testsLine = /^\s*Tests\s+(.+)$/m.exec(stdout)?.[1] ?? '';
    return fromCounts('vitest', testsLine, exitCode);
  }

  // Jest: „Tests:       1 failed, 11 passed, 12 total“
  const jestLine = /^Tests:\s+(.+)$/m.exec(stdout)?.[1];
  if (jestLine !== undefined && /\btotal\b/.test(jestLine)) {
    return fromCounts('jest', jestLine, exitCode);
  }

  // pytest: „===== 1 failed, 12 passed in 0.53s =====“ (auch ohne „=“ im Quiet-Modus)
  const pytestLine =
    /^[=\s]*((?:\d+\s+(?:passed|failed|errors?|skipped|xfailed|xpassed|warnings?)(?:,\s*)?)+)\s*in\s+[\d.]+s/m.exec(
      stdout,
    )?.[1];
  if (pytestLine !== undefined) {
    return fromCounts('pytest', pytestLine, exitCode);
  }

  // go test: „--- PASS:/--- FAIL:“ (verbose) bzw. „ok <pkg> 0.5s“ / „FAIL <pkg>“
  const goVerbose = /^--- (?:PASS|FAIL|SKIP):/m.test(stdout);
  const goPlain = /^(?:ok|FAIL)\s+\S+/m.test(stdout);
  if (goVerbose || goPlain) {
    const passed = (stdout.match(/^--- PASS:/gm) ?? []).length;
    const failed = (stdout.match(/^--- FAIL:/gm) ?? []).length;
    const skipped = (stdout.match(/^--- SKIP:/gm) ?? []).length;
    if (passed + failed + skipped > 0) {
      const counts = renderCounts(passed, failed > 0 ? failed : undefined, skipped);
      return buildSummary(
        'go',
        passed,
        failed,
        skipped,
        counts ?? `Go-Testausgabe nicht eindeutig interpretierbar (${exitCodeLabel(exitCode)})`,
      );
    }
    const failLine = /^FAIL\s+\S+/m.test(stdout);
    return buildSummary(
      'go',
      undefined,
      undefined,
      undefined,
      failLine
        ? 'Go-Testlauf laut Ausgabe fehlgeschlagen (FAIL)'
        : 'Go-Testlauf laut Ausgabe erfolgreich (ok)',
    );
  }

  // Generische Zählung ohne Framework-Banner: „12 passed, 1 failed" —
  // case-insensitiv, bevor der Fallback greift.
  const genericPassed = extractCountInsensitive(stdout, 'passed');
  const genericFailed = extractCountInsensitive(stdout, 'failed');
  const genericSkipped = extractCountInsensitive(stdout, 'skipped');
  if (genericPassed !== undefined || genericFailed !== undefined) {
    const counts = renderCounts(genericPassed, genericFailed, genericSkipped);
    return buildSummary(
      'generic',
      genericPassed,
      genericFailed,
      genericSkipped,
      counts ?? `Testausgabe nicht eindeutig interpretierbar (${exitCodeLabel(exitCode)})`,
    );
  }

  // Generisches PASS/FAIL in der Ausgabe
  const hasFail = /\bFAIL(?:ED)?\b/.test(stdout);
  const hasPass = /\bPASS(?:ED)?\b/.test(stdout);
  if (hasFail || hasPass) {
    return buildSummary(
      'generic',
      undefined,
      undefined,
      undefined,
      hasFail
        ? 'Testlauf laut Ausgabe fehlgeschlagen (FAIL in der Ausgabe)'
        : 'Testlauf laut Ausgabe bestanden (PASS in der Ausgabe)',
    );
  }

  // Ehrlicher Fallback: keine Interpretation erfinden.
  return buildSummary(
    undefined,
    undefined,
    undefined,
    undefined,
    `Testausgabe nicht eindeutig interpretierbar (${exitCodeLabel(exitCode)})`,
  );
}
