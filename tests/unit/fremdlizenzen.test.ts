import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { fremdlizenzen } from '../../scripts/fremdlizenzen.mjs';

let wurzel: string;

beforeEach(() => {
  wurzel = mkdtempSync(path.join(os.tmpdir(), 'auditwall-lizenzen-'));
});

afterEach(() => {
  rmSync(wurzel, { recursive: true, force: true });
});

function paket(ordner: string, name: string, lizenzdatei?: string): void {
  const absolut = path.join(wurzel, ordner);
  mkdirSync(absolut, { recursive: true });
  const inhalt = { name, version: '1.2.3', license: 'MIT' };
  writeFileSync(path.join(absolut, 'package.json'), JSON.stringify(inhalt));
  if (lizenzdatei !== undefined) {
    writeFileSync(path.join(absolut, lizenzdatei), `Lizenztext von ${name}\n`);
  }
}

const metafile = (...dateien: string[]): { inputs: Record<string, unknown> } => ({
  inputs: Object.fromEntries(dateien.map((datei) => [datei, {}])),
});

describe('fremdlizenzen', () => {
  it('nennt jedes gebündelte Paket einmal mit Fassung, Lizenz und Text', () => {
    paket('node_modules/zod', 'zod', 'LICENSE');
    paket('node_modules/@a/b', '@a/b', 'license.md');
    paket('node_modules/zod/node_modules/innen', 'innen', 'LICENCE.txt');
    const text = fremdlizenzen(
      [
        metafile('src/main.ts', 'node_modules/zod/index.js', 'node_modules/zod/v4/core.js'),
        metafile('node_modules/@a/b/x.js', 'node_modules/zod/node_modules/innen/y.js'),
      ],
      wurzel,
    );
    expect([...text.matchAll(/^(\S+) 1\.2\.3 \(MIT\)$/gm)].map((m) => m[1])).toEqual([
      '@a/b',
      'innen',
      'zod',
    ]);
    for (const name of ['@a/b', 'innen', 'zod']) expect(text).toContain(`Lizenztext von ${name}`);
  });

  it('bricht ab, wenn einem gebündelten Paket die Lizenzdatei fehlt', () => {
    paket('node_modules/ohne', 'ohne');
    expect(() => fremdlizenzen([metafile('node_modules/ohne/index.js')], wurzel)).toThrow(
      'ohne: Im Paket fehlt die Lizenzdatei.',
    );
  });
});
