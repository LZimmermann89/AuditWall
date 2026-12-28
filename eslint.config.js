// @ts-check
import tseslint from 'typescript-eslint';

/**
 * ESLint-Flat-Config für das gesamte Monorepo.
 * Basis: typescript-eslint recommended (bewusst ohne zusätzliche Pakete —
 * Leitplanke: minimale Dependencies).
 * `any` ist verboten (Leitplanke: strikte, prüfbare Codebasis).
 */
export default [
  {
    ignores: ['**/dist/**', '**/app-dist/**', '**/node_modules/**', '**/coverage/**'],
  },
  ...tseslint.configs.recommended,
  {
    files: ['**/*.{js,mjs,cjs}'],
    languageOptions: {
      globals: {
        console: 'readonly',
        process: 'readonly',
        globalThis: 'readonly',
        URL: 'readonly',
      },
    },
  },
  {
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
    },
  },
];
