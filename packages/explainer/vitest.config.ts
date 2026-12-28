import { defineConfig } from 'vitest/config';

/**
 * Test-Projekt dieses Pakets: nur Quelltests, keine Build-Artefakte aus dist/.
 * Coverage (nur bei `--coverage`): Ziel ≥ 85 % für alle Metriken.
 */
export default defineConfig({
  test: {
    include: ['src/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.test.ts'],
      thresholds: {
        statements: 85,
        branches: 85,
        functions: 85,
        lines: 85,
      },
    },
  },
});
