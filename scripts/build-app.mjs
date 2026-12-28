#!/usr/bin/env node
/**
 * Bündelt die Electron-Desktop-App mit esbuild in drei getrennte Ziele:
 *
 *   (a) src/main/main.ts       → app-dist/main.mjs     (Electron-Main, Node, ESM)
 *   (b) src/preload/preload.ts → app-dist/preload.cjs  (Preload, Node, CJS, gesandboxt)
 *   (c) src/renderer/main.tsx  → app-dist/renderer.js   (Renderer, Browser, ESM, Preact/JSX)
 *
 * Zusätzlich werden index.html und styles.css nach app-dist/ kopiert. Der
 * Renderer lädt ausschließlich diese lokalen, gebündelten Assets (kein Remote).
 *
 * Determinismus: keine Minifizierung, keine Sourcemaps, keine Zeitstempel. Gleiche
 * Quelle ergibt gleiches Ergebnis. Die Lizenztexte gebündelter Pakete stehen
 * gesammelt in FREMDLIZENZEN.txt.
 */

import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { build } from 'esbuild';

import { fremdlizenzen } from './fremdlizenzen.mjs';

const hier = path.dirname(fileURLToPath(import.meta.url));
const repoWurzel = path.resolve(hier, '..');
const srcDir = path.join(repoWurzel, 'src');
const outDir = path.join(repoWurzel, 'app-dist');

/** Gemeinsame, deterministische Grundoptionen. */
const basis = {
  bundle: true,
  minify: false,
  sourcemap: false,
  legalComments: 'none',
  metafile: true,
  absWorkingDir: repoWurzel,
  logLevel: 'info',
};

async function baueApp() {
  // app-dist neu aufbauen, aber den tsc-Cache (.tsc) unangetastet lassen.
  rmSync(path.join(outDir, 'main.mjs'), { force: true });
  // Veraltetes CJS-Main-Artefakt aus früheren Builds mit-bereinigen, damit
  // `electron .` niemals einen stale Main-Prozess statt der frischen main.mjs lädt.
  rmSync(path.join(outDir, 'main.cjs'), { force: true });
  rmSync(path.join(outDir, 'preload.cjs'), { force: true });
  rmSync(path.join(outDir, 'renderer.js'), { force: true });
  mkdirSync(outDir, { recursive: true });

  // (a) Electron-Main — Node, ESM (Electron ≥28 unterstützt ESM-Main; so
  // funktioniert import.meta.url nativ und korrekt). 'electron' bleibt extern
  // (vom Runtime bereitgestellt); Node-Builtins sind bei platform 'node'
  // automatisch extern.
  const main = await build({
    ...basis,
    entryPoints: [path.join(srcDir, 'main', 'main.ts')],
    outfile: path.join(outDir, 'main.mjs'),
    platform: 'node',
    format: 'esm',
    target: 'node20',
    external: ['electron'],
  });

  // (b) Preload — Node, CommonJS, gesandboxt.
  const preload = await build({
    ...basis,
    entryPoints: [path.join(srcDir, 'preload', 'preload.ts')],
    outfile: path.join(outDir, 'preload.cjs'),
    platform: 'node',
    format: 'cjs',
    target: 'node20',
    external: ['electron'],
  });

  // (c) Renderer — Browser, ESM, Preact/JSX. Preact wird eingebündelt.
  const renderer = await build({
    ...basis,
    entryPoints: [path.join(srcDir, 'renderer', 'main.tsx')],
    outfile: path.join(outDir, 'renderer.js'),
    platform: 'browser',
    format: 'esm',
    target: 'chrome120',
    jsx: 'automatic',
    jsxImportSource: 'preact',
  });

  writeFileSync(
    path.join(outDir, 'FREMDLIZENZEN.txt'),
    fremdlizenzen(
      [main, preload, renderer].map(({ metafile }) => metafile),
      repoWurzel,
    ),
  );

  // Statische Renderer-Assets kopieren.
  copyFileSync(path.join(srcDir, 'renderer', 'index.html'), path.join(outDir, 'index.html'));
  copyFileSync(path.join(srcDir, 'renderer', 'styles.css'), path.join(outDir, 'styles.css'));

  // Windows-Fenster-/Taskbar-Icon neben die main.mjs legen. macOS ignoriert es
  // (dort zaehlt die .icns im App-Bundle); Windows/Linux nutzen es zur Laufzeit.
  // Best-effort (wie die Nutzung in main.ts): fehlt die ICO, wird der macOS-Build
  // nicht an das Windows-Asset gekoppelt.
  const icoQuelle = path.join(repoWurzel, 'resources', 'AuditWall.ico');
  if (existsSync(icoQuelle)) {
    copyFileSync(icoQuelle, path.join(outDir, 'AuditWall.ico'));
  }

  // SBOM (CycloneDX 1.5, deterministisch) neben die gebündelte main.mjs legen —
  // die Beleg-Ansicht zeigt ihren Hash.
  const sbomZiel = path.join(outDir, 'sbom.cdx.json');
  const sbom = spawnSync(
    process.execPath,
    [path.join(hier, 'generate-sbom.mjs'), '--out', sbomZiel, '--quiet'],
    { stdio: 'inherit' },
  );
  if (sbom.status !== 0) {
    throw new Error(`SBOM-Erzeugung fehlgeschlagen (Exit ${sbom.status ?? 'null'}).`);
  }

  process.stdout.write(`App gebündelt nach ${outDir}\n`);
}

baueApp().catch((fehler) => {
  process.stderr.write(`App-Build fehlgeschlagen: ${String(fehler)}\n`);
  process.exitCode = 1;
});
