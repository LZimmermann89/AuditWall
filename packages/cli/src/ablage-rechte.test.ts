/** Akten sind nur für den Benutzer lesbar, der sie angelegt hat. */

import { chmodSync, mkdirSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { makeTestCtx, run, stdoutText, type TestCtx } from './testing/helpers.js';

const offene = vi.hoisted(() => ({ ordner: undefined as string[] | undefined }));
vi.mock('@auditwall/audit-store', async (original) => {
  const store = await original<typeof import('@auditwall/audit-store')>();
  return {
    ...store,
    offeneAblageordner: (root: string) => offene.ordner ?? store.offeneAblageordner(root),
  };
});

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
  offene.ordner = undefined;
});

afterEach(() => {
  t.cleanup();
});

/** Alle Pfade unter `ordner`, die andere Benutzer lesen oder öffnen dürfen. */
function offenePfade(ordner: string): string[] {
  return readdirSync(ordner, { recursive: true, encoding: 'utf8' }).filter(
    (name) => (statSync(path.join(ordner, name)).mode & 0o077) !== 0,
  );
}

describe.skipIf(process.platform === 'win32')('Rechte der Ablage', () => {
  it('legt jeden Ordner und jede Datei nur für den Eigentümer an', async () => {
    const ereignis = (felder: object): string =>
      JSON.stringify({ session_id: 'rechte1', ...felder });
    await run(t, ['ingest'], ereignis({ event_type: 'session.start' }));
    await run(
      t,
      ['ingest'],
      ereignis({
        event_type: 'tool.post',
        tool: {
          name: 'Bash',
          input: { command: 'mysql -pgeheim' },
          response: { exit_code: 0 },
        },
      }),
    );
    await run(t, ['ingest'], ereignis({ event_type: 'session.end' }));
    await run(t, ['readiness', '--html']);
    const pfade = readdirSync(t.root, { recursive: true, encoding: 'utf8' });
    for (const datei of ['events.jsonl', 'redactions.jsonl', 'session.md', 'manifest.json']) {
      expect(pfade.some((name) => name.endsWith(datei))).toBe(true);
    }
    expect(pfade).toContain('readiness-report.html');
    expect(offenePfade(t.root)).toEqual([]);
  });

  it('doctor schließt eine offene Ablage', async () => {
    const sessions = path.join(t.root, 'default', 'sessions');
    mkdirSync(sessions, { recursive: true });
    chmodSync(sessions, 0o755);
    expect(await run(t, ['doctor'])).toBe(0);
    expect(stdoutText(t)).toContain('Zugriff auf die Akten: nur der eigene Benutzer');
    expect(statSync(sessions).mode & 0o777).toBe(0o700);
  });

  it('doctor meldet Ordner, die offen bleiben, und nennt den Befehl', async () => {
    offene.ordner = ['/ablage/default/sessions'];
    expect(await run(t, ['doctor'])).toBe(1);
    expect(stdoutText(t)).toContain('chmod 700 "/ablage/default/sessions"');
  });
});
