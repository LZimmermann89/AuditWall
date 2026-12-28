/**
 * Bündelt den eigenständigen Aufzeichnungs-Hook für die verpackte App (macOS und
 * Windows) und legt die Lizenztexte der Pakete daneben, deren Code darin steckt.
 */

import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { build } from 'esbuild';

import { fremdlizenzen } from './fremdlizenzen.mjs';

const HIER = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HIER, '..');

/**
 * @param {string} ordner Zielordner, wird bei Bedarf angelegt
 * @returns {Promise<string>} Pfad des gebündelten Hooks
 */
export async function buendleHook(ordner) {
  mkdirSync(ordner, { recursive: true });
  const ziel = path.join(ordner, 'auditwall-hook.mjs');
  const { metafile } = await build({
    entryPoints: [path.join(HIER, 'hook-entry.mjs')],
    outfile: ziel,
    absWorkingDir: REPO,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node20',
    minify: false,
    sourcemap: false,
    legalComments: 'none',
    metafile: true,
    logLevel: 'warning',
    banner: { js: '#!/usr/bin/env node' },
  });
  chmodSync(ziel, 0o755);
  writeFileSync(path.join(ordner, 'FREMDLIZENZEN.txt'), fremdlizenzen([metafile], REPO));
  return ziel;
}
