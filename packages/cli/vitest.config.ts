import { defineConfig } from 'vitest/config';

/**
 * Test-Projekt des CLI-Pakets.
 * Mindestens 80 % der Anweisungen müssen getestet sein, geprüft über den
 * Threshold. `bin.ts` ist ein dünner Prozess-Wrapper (liest process.argv/stdin
 * und setzt den Exit-Code) und von der Zählung ausgenommen — die gesamte
 * Logik liegt testbar in `cli.ts`/`commands/*` und wird dort gemessen.
 */
export default defineConfig({
  test: {
    include: ['src/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.test.ts', 'src/testing/**', 'src/bin.ts'],
      reporter: ['text'],
      thresholds: {
        statements: 80,
        lines: 80,
      },
    },
  },
});
