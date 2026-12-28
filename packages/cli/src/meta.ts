/**
 * Metadaten der CLI (Name/Version aus der eigenen package.json).
 *
 * Funktioniert sowohl aus `src/` (Tests) als auch aus `dist/` (Build),
 * weil die package.json in beiden Fällen genau eine Ebene über der Datei liegt.
 */

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** Name und Version der installierten CLI. */
export interface CliMeta {
  name: string;
  version: string;
}

let cached: CliMeta | null = null;

/** Liest Name und Version aus der package.json des CLI-Pakets (gecacht). */
export function cliMeta(): CliMeta {
  if (cached !== null) {
    return cached;
  }
  const packageJsonPath = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'package.json');
  const roh: unknown = JSON.parse(readFileSync(packageJsonPath, 'utf8'));
  const record = roh as { name?: unknown; version?: unknown };
  cached = {
    name: typeof record.name === 'string' ? record.name : 'auditwall',
    version: typeof record.version === 'string' ? record.version : '0.0.0',
  };
  return cached;
}
