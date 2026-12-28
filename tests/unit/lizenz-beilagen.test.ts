import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { buendleHook } from '../../scripts/hook-buendel.mjs';
import { lizenzBeilegen } from '../../scripts/lizenz-beilegen.mjs';

const REPO = path.resolve(import.meta.dirname, '..', '..');
const lies = (...teile: string[]): string => readFileSync(path.join(...teile), 'utf8');

let ordner: string;

beforeEach(() => {
  ordner = mkdtempSync(path.join(os.tmpdir(), 'auditwall-beilagen-'));
});

afterEach(() => {
  rmSync(ordner, { recursive: true, force: true });
});

describe('Lizenztexte bei jeder Weitergabe', () => {
  it('legt LICENSE und NOTICE unverändert bei', () => {
    lizenzBeilegen(ordner);
    for (const datei of ['LICENSE', 'NOTICE']) {
      expect(lies(ordner, datei)).toBe(lies(REPO, datei));
    }
  });

  it('der gebündelte Hook bringt die Lizenztexte seiner Pakete mit', async () => {
    const hook = await buendleHook(path.join(ordner, 'hooks'));
    const lizenzen = lies(path.dirname(hook), 'FREMDLIZENZEN.txt');
    expect(lizenzen).toMatch(/^zod \d+\.\d+\.\d+ \(MIT\)$/m);
    expect(lizenzen).toContain(lies(REPO, 'node_modules', 'zod', 'LICENSE').trim());
  });

  it('jedes npm-Paket nimmt LICENSE und NOTICE mit', () => {
    const pakete = readdirSync(path.join(REPO, 'packages'));
    expect(pakete.length).toBeGreaterThan(0);
    for (const paket of pakete) {
      const { files, scripts } = JSON.parse(lies(REPO, 'packages', paket, 'package.json')) as {
        files: string[];
        scripts?: { prepack?: string };
      };
      expect(files, paket).toEqual(expect.arrayContaining(['LICENSE', 'NOTICE']));
      expect(scripts?.prepack, paket).toBe('node ../../scripts/lizenz-beilegen.mjs');
    }
  });

  it('beide Paketierer legen Lizenz und Hook über dieselben Helfer bei', () => {
    for (const skript of ['package-macos.mjs', 'package-windows.mjs']) {
      const code = lies(REPO, 'scripts', skript);
      expect(code, skript).toContain('lizenzBeilegen(appRoot)');
      expect(code, skript).toContain("buendleHook(path.join(appRoot, 'hooks'))");
    }
  });
});
