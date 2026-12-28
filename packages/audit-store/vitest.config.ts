import { defineConfig } from 'vitest/config';

/**
 * Test-Projekt dieses Pakets: nur Quelltests, keine Build-Artefakte aus dist/.
 * Coverage-Ziel: ≥ 85 % Statement-Abdeckung in diesem Paket.
 */
export default defineConfig({
  test: {
    include: ['src/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.test.ts', 'src/testing/**'],
      reporter: ['text'],
      thresholds: {
        statements: 85,
      },
    },
  },
});
