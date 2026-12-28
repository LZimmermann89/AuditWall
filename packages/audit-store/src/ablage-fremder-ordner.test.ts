import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';

import { ensureConfig, offeneAblageordner } from './config.js';

// Rechte ändern darf nur, wem ein Ordner gehört. Das lässt sich ohne zweiten
// Benutzer nur nachstellen.
vi.mock('node:fs', async (original) => {
  const fs = await original<typeof import('node:fs')>();
  return {
    ...fs,
    chmodSync: (pfad: string, rechte: number): void => {
      if (pfad.endsWith('sessions')) {
        throw Object.assign(new Error('EPERM: operation not permitted'), { code: 'EPERM' });
      }
      fs.chmodSync(pfad, rechte);
    },
  };
});

const root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-fremd-'));
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

it.skipIf(process.platform === 'win32')(
  'zeichnet weiter auf, wenn sich die Rechte nicht ändern lassen',
  () => {
    const sessions = path.join(root, 'default', 'sessions');
    mkdirSync(sessions, { recursive: true, mode: 0o755 });
    expect(ensureConfig(root).workspace_default).toBe('default');
    expect(offeneAblageordner(root)).toEqual([sessions]);
  },
);
