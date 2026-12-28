/**
 * Fremde Bausteine der GitHub-Prüfung sind auf einen Commit festgelegt. Eine Marke
 * wie `@v4` kann der Anbieter jederzeit auf anderen Code zeigen lassen.
 */

import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const ORDNER = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '.github',
  'workflows',
);

describe('Bausteine der GitHub-Prüfung', () => {
  it('nennen einen vollen Commit und dahinter die Version', () => {
    const verwendungen = readdirSync(ORDNER)
      .filter((datei) => /\.ya?ml$/.test(datei))
      .flatMap((datei) => readFileSync(path.join(ORDNER, datei), 'utf8').split('\n'))
      .filter((zeile) => /^\s*(?:-\s*)?uses:/.test(zeile));
    expect(verwendungen.length).toBeGreaterThan(0);
    for (const zeile of verwendungen) {
      expect(zeile).toMatch(/uses: [\w.-]+\/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$/);
    }
  });
});
