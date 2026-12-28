import { defineConfig } from 'vitest/config';

/**
 * Zentrale Vitest-Konfiguration für das Monorepo.
 * Jedes Workspace-Paket unter `packages/*` wird als eigenes Test-Projekt eingebunden;
 * repoweite Tests (z. B. der Free-Forever-Guard) liegen unter `tests/`.
 */
export default defineConfig({
  test: {
    projects: [
      'packages/*',
      {
        test: {
          name: 'repo',
          include: ['tests/unit/**/*.test.ts'],
        },
      },
      {
        test: {
          name: 'app',
          environment: 'node',
          include: ['src/**/*.test.ts', 'src/**/*.test.tsx'],
        },
      },
    ],
  },
});
