/**
 * Tests für die Auflösung von Session-Bezeichnern und offene Sessions.
 */

import { mkdirSync, renameSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions, listSessionsById } from '@auditwall/audit-store';

import { CliError } from './context.js';
import { findOpenSession, findOpenSessionById, resolveSessionRef } from './session-lookup.js';
import { makeTestCtx, run, stdoutText, type TestCtx } from './testing/helpers.js';

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

describe('resolveSessionRef', () => {
  it('löst Session-ID, Ordnernamen und Pfad auf denselben Ordner auf', async () => {
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'ref1' }));
    const session = listSessions(t.root)[0];
    const dir = session?.sessionDir ?? '';
    const folderName = session?.folderName ?? '';

    expect(resolveSessionRef('ref1', t.root, t.root)).toBe(dir);
    expect(resolveSessionRef(folderName, t.root, t.root)).toBe(dir);
    expect(resolveSessionRef(dir, t.root, t.root)).toBe(dir);
  });

  it('findet eine Akte über die Session-ID auch in einem umbenannten Ordner', async () => {
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'ref1' }));
    const dir = listSessions(t.root)[0]?.sessionDir ?? '';
    const neu = path.join(path.dirname(dir), 'Angebot Musterfirma');
    renameSync(dir, neu);
    expect(resolveSessionRef('ref1', t.root, t.root)).toBe(neu);
  });

  describe('Anfang einer Session-ID', () => {
    const starte = (id: string, workspace = 'a'): Promise<number> =>
      run(
        t,
        ['ingest', '--workspace', workspace],
        JSON.stringify({ event_type: 'session.start', session_id: id }),
      );
    const ordner = (id: string): string | undefined =>
      listSessionsById(t.root, id).at(-1)?.sessionDir;

    it('genügt, wenn er eindeutig ist, auch so wie »auditwall sessions« ihn zeigt', async () => {
      const lang = '2c279931-00d3-4388-bed1-224b2c910aae';
      await starte(lang);
      await starte('andere-sitzung');
      await run(t, ['sessions']);
      const gezeigt = /2c279931\S*/.exec(stdoutText(t))?.[0] ?? '';
      expect(gezeigt).not.toBe(lang);
      expect(resolveSessionRef(gezeigt, t.root, t.root)).toBe(ordner(lang));
      expect(resolveSessionRef('2c27', t.root, t.root)).toBe(ordner(lang));
    });

    it('trifft nichts, wenn er zu kurz ist oder aus der Mitte stammt', async () => {
      await starte('2c279931');
      for (const ref of ['2c2', '', 'c279']) {
        expect(() => resolveSessionRef(ref, t.root, t.root)).toThrowError(/Keine Session zu/);
      }
    });

    it('meldet mehrere passende Sitzungen mit ihren Pfaden', async () => {
      await starte('gleich-eins');
      await starte('gleich-zwei');
      expect(() => resolveSessionRef('gleich', t.root, t.root)).toThrowError(
        expect.objectContaining({
          message: expect.stringMatching(
            new RegExp(`mehrdeutig[^]*${ordner('gleich-eins')}[^]*${ordner('gleich-zwei')}`),
          ),
        }),
      );
      expect(resolveSessionRef('gleich-e', t.root, t.root)).toBe(ordner('gleich-eins'));
    });

    it('nimmt bei einer fortgesetzten Sitzung die jüngste Akte und nennt die übrigen', async () => {
      await starte('fortgesetzt', 'a');
      await starte('fortgesetzt', 'b');
      const zeilen: string[] = [];
      expect(resolveSessionRef('fortg', t.root, t.root, (zeile) => zeilen.push(zeile))).toBe(
        ordner('fortgesetzt'),
      );
      expect(zeilen.join('\n')).toContain('Zur Session »fortgesetzt« gibt es 2 Akten');
    });
  });

  it('wirft bei unbekannten Bezeichnern einen deutschen Fehler', () => {
    expect(() => resolveSessionRef('nix', t.root, t.root)).toThrowError(CliError);
    expect(() => resolveSessionRef('nix', t.root, t.root)).toThrowError(/Keine Session zu »nix«/);
  });

  it('nimmt bei mehreren Akten zu einer Session-ID die jüngste und nennt die übrigen', async () => {
    await run(
      t,
      ['ingest', '--workspace', 'a'],
      JSON.stringify({ event_type: 'session.start', session_id: 'doppelt' }),
    );
    await run(
      t,
      ['ingest', '--workspace', 'b'],
      JSON.stringify({ event_type: 'session.start', session_id: 'doppelt' }),
    );
    const [erste, zweite] = listSessionsById(t.root, 'doppelt');
    const zeilen: string[] = [];
    expect(resolveSessionRef('doppelt', t.root, t.root, (zeile) => zeilen.push(zeile))).toBe(
      zweite?.sessionDir,
    );
    expect(zeilen.join('\n')).toContain('gibt es 2 Akten');
    expect(zeilen.join('\n')).toContain(erste?.sessionDir);
    expect(zeilen.join('\n')).not.toContain(zweite?.sessionDir);
  });

  it('meldet einen Ordnernamen, den es in zwei Workspaces gibt, als mehrdeutig', () => {
    for (const workspace of ['a', 'b']) {
      mkdirSync(path.join(t.root, workspace, 'sessions', '2026-07-06', 'gleich'), {
        recursive: true,
      });
    }
    expect(() => resolveSessionRef('gleich', t.root, t.root)).toThrowError(/mehrdeutig/);
  });
});

describe('findOpenSession', () => {
  it('findet nur offene Sessions des richtigen Workspaces', async () => {
    await run(
      t,
      ['ingest', '--workspace', 'w1'],
      JSON.stringify({ event_type: 'session.start', session_id: 'offen1' }),
    );
    await run(
      t,
      ['ingest', '--workspace', 'w2'],
      JSON.stringify({ event_type: 'session.start', session_id: 'zu1' }),
    );
    await run(
      t,
      ['ingest', '--workspace', 'w2'],
      JSON.stringify({ event_type: 'session.end', session_id: 'zu1' }),
    );

    expect(findOpenSession(t.root, 'w1')?.manifest?.session.session_id).toBe('offen1');
    expect(findOpenSession(t.root, 'w2')).toBeNull();
    // Über die ID auch ohne den Workspace zu kennen.
    expect(findOpenSessionById(t.root, 'offen1')?.workspace).toBe('w1');
    expect(findOpenSessionById(t.root, 'zu1')).toBeNull();
  });

  it('ignoriert Ordner ohne Manifest', () => {
    mkdirSync(path.join(t.root, 'w3', 'sessions', '2026-07-06', 'kaputt'), { recursive: true });
    expect(findOpenSession(t.root, 'w3')).toBeNull();
  });
});
