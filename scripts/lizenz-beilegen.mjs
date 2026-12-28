#!/usr/bin/env node
/**
 * Legt LICENSE und NOTICE von AuditWall in einen Ordner, der weitergegeben wird: in
 * die App und in jedes npm-Paket. Die Apache-Lizenz verlangt beide Dateien bei jeder
 * Weitergabe (Abschnitt 4).
 *
 * In den Paketen läuft das Skript als `prepack` im jeweiligen Paketordner. Die Kopien
 * dort stehen in .gitignore, gepflegt werden nur die Dateien in der Wurzel.
 */

import { copyFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** @param {string} ziel Vorhandener Ordner, in den die Dateien kopiert werden */
export function lizenzBeilegen(ziel) {
  for (const datei of ['LICENSE', 'NOTICE']) {
    copyFileSync(path.join(REPO, datei), path.join(ziel, datei));
  }
}

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === import.meta.filename) {
  lizenzBeilegen(process.cwd());
}
