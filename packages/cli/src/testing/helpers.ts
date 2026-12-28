/**
 * Test-Helfer für die CLI-Tests.
 * Nur für Tests gedacht — nicht über src/index.ts exportiert und von der
 * Coverage-Zählung ausgenommen (siehe vitest.config.ts).
 */

import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { runCli } from '../cli.js';
import type { CliContext } from '../context.js';

/** Testkontext mit temporärem AUDITWALL_HOME und abgefangener Ausgabe. */
export interface TestCtx {
  /** Temporärer Audit-Root (AUDITWALL_HOME). */
  root: string;
  ctx: CliContext;
  stdoutLines: string[];
  stderrLines: string[];
  setStdin: (text: string) => void;
  cleanup: () => void;
}

/** Erzeugt einen isolierten Testkontext (eigener Audit-Root pro Test). */
export function makeTestCtx(extraEnv: NodeJS.ProcessEnv = {}): TestCtx {
  const root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-cli-'));
  let stdin = '';
  const stdoutLines: string[] = [];
  const stderrLines: string[] = [];
  const ctx: CliContext = {
    env: { AUDITWALL_HOME: root, ...extraEnv },
    cwd: root,
    out: (line) => stdoutLines.push(line),
    err: (line) => stderrLines.push(line),
    readStdin: () => Promise.resolve(stdin),
  };
  return {
    root,
    ctx,
    stdoutLines,
    stderrLines,
    setStdin: (text) => {
      stdin = text;
    },
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  };
}

/** Führt die CLI im Testkontext aus (optional mit stdin-Inhalt). */
export async function run(t: TestCtx, argv: string[], stdin?: string): Promise<number> {
  if (stdin !== undefined) {
    t.setStdin(stdin);
  }
  return runCli(argv, t.ctx);
}

/** Gesamte stdout-Ausgabe als ein String (für contains-Assertions). */
export function stdoutText(t: TestCtx): string {
  return t.stdoutLines.join('\n');
}

/** Gesamte stderr-Ausgabe als ein String. */
export function stderrText(t: TestCtx): string {
  return t.stderrLines.join('\n');
}
