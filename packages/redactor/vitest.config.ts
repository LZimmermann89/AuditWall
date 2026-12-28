import { defineConfig } from 'vitest/config';

/**
 * Test-Projekt dieses Pakets: nur Quelltests, keine Build-Artefakte aus dist/.
 * Coverage (V8) misst ausschließlich den Quellcode unter src/.
 * Coverage-Ziel: ≥ 80 % Statements — als Threshold
 * verankert, damit CI-Läufe mit `--coverage` das Ziel technisch erzwingen.
 */
export default defineConfig({
  test: {
    include: ['src/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.test.ts'],
      reporter: ['text'],
      thresholds: {
        statements: 80,
        lines: 80,
      },
    },
  },
});
