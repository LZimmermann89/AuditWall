import { defineConfig } from 'vitest/config';

/** Test-Projekt dieses Pakets: nur Quelltests, keine Build-Artefakte aus dist/. */
export default defineConfig({
  test: {
    include: ['src/**/*.test.ts'],
  },
});
