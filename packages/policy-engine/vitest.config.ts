import { defineConfig } from 'vitest/config';

/**
 * Test-Projekt dieses Pakets: nur Quelltests, keine Build-Artefakte aus dist/.
 * Coverage-Untergrenze ≥ 80 % (Querschnittsvorgabe), damit die
 * Abdeckung nicht unbemerkt abrutschen kann.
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
