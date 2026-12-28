import { defineConfig } from '@playwright/test';

/**
 * Playwright-Konfiguration NUR für den echten Electron-GUI-Smoke-Test
 * (`tests/e2e/app-smoke.spec.ts`). Bewusst NICHT Teil von `npm run verify`
 * (headless-unsicher, siehe scripts/app-runtime-noport.mjs für das gleiche
 * Muster) — eigenes npm-Skript `npm run app:e2e`, das zuerst
 * `npm run app:build` ausführt (siehe package.json).
 *
 * `_electron.launch()` braucht KEIN `playwright install`: es startet die
 * App-eigene, bereits als devDependency vorhandene Electron-Binary (kein
 * zusätzlicher Chromium-Download, kein separater Browser-Treiber).
 */
export default defineConfig({
  testDir: './tests/e2e',
  testMatch: /.*\.spec\.ts/,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: Boolean(process.env['CI']),
  reporter: [['list']],
});
