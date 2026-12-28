/**
 * Tests des Pfad-Containments (fail-closed): `..`-, absolute und
 * Symlink-Ausbrüche werden abgelehnt; bekannte Sessions werden aufgelöst.
 */

import { mkdtempSync, realpathSync, rmSync, symlinkSync, mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  PathContainmentError,
  assertInsideRoot,
  resolveContainedSessionDir,
} from './path-guard.js';
import { baueSession } from './testing.js';

let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-guard-'));
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('assertInsideRoot', () => {
  it('akzeptiert einen Unterordner', () => {
    const unter = path.join(root, 'sub');
    mkdirSync(unter);
    // assertInsideRoot löst Symlinks auf (realpath) — daher Realpfad vergleichen.
    expect(assertInsideRoot(unter, root)).toBe(realpathSync(unter));
  });

  it('lehnt einen absoluten Ausbruch ab', () => {
    expect(() => assertInsideRoot('/etc', root)).toThrow(PathContainmentError);
  });

  it('lehnt einen ..-Ausbruch ab', () => {
    const draussen = path.resolve(root, '..');
    expect(() => assertInsideRoot(draussen, root)).toThrow(PathContainmentError);
  });

  it('lehnt einen Symlink-Ausbruch ab', () => {
    const ausserhalb = mkdtempSync(path.join(os.tmpdir(), 'auditwall-ausserhalb-'));
    const link = path.join(root, 'link');
    symlinkSync(ausserhalb, link);
    try {
      expect(() => assertInsideRoot(link, root)).toThrow(PathContainmentError);
    } finally {
      rmSync(ausserhalb, { recursive: true, force: true });
    }
  });
});

describe('resolveContainedSessionDir', () => {
  it('löst eine bekannte Session per Session-ID auf', () => {
    const sessionDir = baueSession(root, { sessionId: 'known-1' });
    expect(resolveContainedSessionDir('known-1', root)).toBe(realpathSync(sessionDir));
  });

  it('lehnt einen ..-Ausbruch als Referenz ab', () => {
    expect(() => resolveContainedSessionDir('../../etc', root)).toThrow(PathContainmentError);
  });

  it('lehnt einen absoluten Ausbruch als Referenz ab', () => {
    expect(() => resolveContainedSessionDir('/etc/passwd', root)).toThrow(PathContainmentError);
  });

  it('lehnt eine unbekannte Referenz ab', () => {
    expect(() => resolveContainedSessionDir('gibt-es-nicht', root)).toThrow(PathContainmentError);
  });
});
