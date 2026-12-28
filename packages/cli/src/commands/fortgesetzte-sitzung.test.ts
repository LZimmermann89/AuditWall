/**
 * Eine Sitzung, eine Akte: Agenten melden einen Beginn auch beim Verdichten und beim
 * Fortsetzen und wechseln während der Arbeit den Ordner. Die Akte darf dabei nicht
 * unbemerkt in mehrere zerfallen.
 */

import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  CONFIG_DIR_NAME,
  SESSION_LOCK_FILE,
  SessionStore,
  listSessions,
  listSessionsById,
  loadSession,
  type AuditEvent,
  type SessionSummary,
} from '@auditwall/audit-store';

import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from '../testing/helpers.js';

const SID = '3f0c2a51-aaaa-4bbb-8ccc-1234567890ab';
let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

async function hook(name: string, felder: Record<string, unknown> = {}): Promise<number> {
  return run(
    t,
    ['hook'],
    JSON.stringify({ session_id: SID, cwd: '/home/dev/projekt', hook_event_name: name, ...felder }),
  );
}

function akten(): SessionSummary[] {
  return listSessionsById(t.root, SID);
}

function ereignisse(akte: SessionSummary | undefined): AuditEvent[] {
  return loadSession(akte?.sessionDir ?? '').events;
}

async function beendeteSitzung(): Promise<void> {
  await hook('SessionStart', { source: 'startup' });
  await hook('UserPromptSubmit', { prompt: 'Teil eins' });
  await hook('SessionEnd', { reason: 'prompt_input_exit' });
}

describe('offene Sitzung', () => {
  it('führt die Akte nach dem Verdichten weiter und nennt den Anlass', async () => {
    await hook('SessionStart', { source: 'startup' });
    await hook('UserPromptSubmit', { prompt: 'Teil eins' });
    await hook('SessionStart', { source: 'compact' });
    await hook('SessionEnd', { reason: 'other' });

    expect(akten()).toHaveLength(1);
    const liste = ereignisse(akten()[0]);
    expect(liste.map((e) => e.event_type)).toEqual([
      'session.start',
      'prompt.user',
      'session.start',
      'session.end',
    ]);
    expect(liste[0]?.start).toEqual({ source: 'startup' });
    expect(liste[2]?.start).toEqual({ source: 'compact' });
    expect(liste[2]?.explanation.summary).toContain('zusammengefasst');
    expect(liste[2]?.explanation.basis).toContain('start.source');
    expect(akten()[0]?.manifest?.finalized_at).not.toBeNull();
    const bericht = readFileSync(path.join(akten()[0]?.sessionDir ?? '', 'session.md'), 'utf8');
    expect(bericht).toContain('Gespräch verdichtet, Sitzung läuft weiter');
  });

  it('führt die Akte weiter, wenn die Sitzung ohne Abschluss abbrach', async () => {
    await hook('SessionStart', { source: 'startup' });
    await hook('SessionStart', { source: 'resume' });
    expect(akten()).toHaveLength(1);
    expect(ereignisse(akten()[0])[1]?.start).toEqual({ source: 'resume' });
  });

  it('bleibt bei einem Ordnerwechsel in derselben Akte', async () => {
    await hook('SessionStart', { source: 'startup' });
    await hook('UserPromptSubmit', { prompt: 'x', cwd: '/home/dev/projekt/packages/kern' });
    await hook('SessionEnd', { cwd: '/tmp/anderswo' });

    expect(akten()).toHaveLength(1);
    expect(akten()[0]?.workspace).toBe('projekt');
    expect(ereignisse(akten()[0])).toHaveLength(3);
  });

  it('trennt Sitzungen, deren IDs gleich beginnen', async () => {
    const zweite = `${SID.slice(0, 8)}-dddd-4bbb-8ccc-1234567890ab`;
    await hook('SessionStart');
    await hook('SessionStart', { session_id: zweite });
    await hook('UserPromptSubmit', { prompt: 'x', session_id: zweite });
    expect(ereignisse(akten()[0])).toHaveLength(1);
    expect(ereignisse(listSessionsById(t.root, zweite)[0])).toHaveLength(2);
  });

  it('beachtet einen ausdrücklich genannten Workspace', async () => {
    const start = JSON.stringify({ event_type: 'session.start', session_id: SID });
    await run(t, ['ingest', '--workspace', 'a'], start);
    await run(t, ['ingest', '--workspace', 'b'], start);
    expect(
      akten()
        .map((akte) => akte.workspace)
        .sort(),
    ).toEqual(['a', 'b']);
  });
});

describe('ingest', () => {
  it('beginnt ohne Session-ID mit jedem session.start eine eigene Akte', async () => {
    const start = JSON.stringify({ event_type: 'session.start' });
    await run(t, ['ingest'], start);
    await run(t, ['ingest'], start);
    expect(listSessions(t.root)).toHaveLength(2);
  });

  it('nimmt start_source nur mit bekanntem Wert und nur bei session.start an', async () => {
    const eingabe = (felder: Record<string, unknown>): string =>
      JSON.stringify({ event_type: 'session.start', session_id: SID, ...felder });
    expect(await run(t, ['ingest'], eingabe({ start_source: 'neu' }))).toBe(2);
    expect(stderrText(t)).toContain('muss einer dieser Werte sein: startup, resume');
    expect(
      await run(t, ['ingest'], eingabe({ start_source: 'resume', event_type: 'session.end' })),
    ).toBe(2);
    expect(stderrText(t)).toContain('»start_source« ist nur bei');
    expect(akten()).toHaveLength(0);
    expect(await run(t, ['ingest'], eingabe({ start_source: 'resume' }))).toBe(0);
    expect(ereignisse(akten()[0])[0]?.start).toEqual({ source: 'resume' });
  });
});

describe('abgeschlossene Sitzung', () => {
  it('legt beim Fortsetzen eine Folgeakte an, die auf die frühere verweist', async () => {
    await beendeteSitzung();
    await hook('SessionStart', { source: 'resume', cwd: '/home/dev/anderes-projekt' });
    await hook('UserPromptSubmit', { prompt: 'Teil zwei' });

    const [erste, zweite] = akten();
    expect(akten()).toHaveLength(2);
    const letztes = ereignisse(erste).at(-1);
    const beginn = ereignisse(zweite)[0];
    expect(beginn?.start).toEqual({
      source: 'resume',
      continues: { folder: erste?.folderName, event_hash: letztes?.integrity.event_hash },
    });
    expect(beginn?.explanation.summary).toContain(erste?.folderName);
    expect(beginn?.explanation.basis).toContain('start.continues');
    expect(ereignisse(zweite)).toHaveLength(2);
  });

  it('nimmt Nachzügler auch aus einem anderen Ordner nicht an', async () => {
    await beendeteSitzung();
    await hook('UserPromptSubmit', { prompt: 'zu spät', cwd: '/tmp/anderswo' });
    expect(akten()).toHaveLength(1);
    expect(ereignisse(akten()[0])).toHaveLength(3);
    expect(stderrText(t)).toContain('bereits finalisiert');
  });

  it('findet zur Session-ID die jüngste Akte und nennt die frühere', async () => {
    await beendeteSitzung();
    await hook('SessionStart', { source: 'resume' });
    await hook('SessionEnd');
    expect(await run(t, ['report', SID])).toBe(0);
    expect(stderrText(t)).toContain('gibt es 2 Akten');
    expect(stderrText(t)).toContain(akten()[0]?.sessionDir);
    expect(stdoutText(t)).toContain(akten()[1]?.sessionDir);
  });
});

describe('verify bei fortgesetzter Sitzung', () => {
  beforeEach(async () => {
    await beendeteSitzung();
    await hook('SessionStart', { source: 'resume' });
    await hook('SessionEnd');
    await hook('SessionStart', { source: 'resume' });
    await hook('SessionEnd');
    t.stdoutLines.length = 0;
  });

  it('prüft alle früheren Akten mit', async () => {
    expect(akten()).toHaveLength(3);
    expect(await run(t, ['verify', SID])).toBe(0);
    for (const akte of akten().slice(0, 2)) {
      expect(stdoutText(t)).toContain(
        `Vorgängerakte ${akte.folderName}: gültig, schließt lückenlos an.`,
      );
    }
  });

  it('meldet eine veränderte frühere Akte als ungültig', async () => {
    const datei = path.join(akten()[0]?.sessionDir ?? '', 'events.jsonl');
    writeFileSync(datei, readFileSync(datei, 'utf8').replace('Teil eins', 'Teil 1'));
    expect(await run(t, ['verify', SID])).toBe(1);
    expect(stdoutText(t)).toContain(`Vorgängerakte ${akten()[0]?.folderName}: UNGÜLTIG`);
    expect(stdoutText(t)).toContain('eine frühere Akte derselben Sitzung');
  });

  it('erkennt eine ausgetauschte frühere Akte am Hash in der Folgeakte', async () => {
    const alt = akten()[0]?.sessionDir ?? '';
    const letzte = akten().at(-1)?.sessionDir ?? '';
    renameSync(alt, path.join(t.root, 'weggelegt'));
    // Ein zweiter Audit-Ordner liefert eine in sich gültige Akte mit gleicher ID.
    const fremd = makeTestCtx();
    try {
      const start = JSON.stringify({ event_type: 'session.start', session_id: SID });
      await run(fremd, ['ingest'], start);
      await run(fremd, ['ingest'], start.replace('session.start', 'session.end'));
      renameSync(listSessionsById(fremd.root, SID)[0]?.sessionDir ?? '', alt);
    } finally {
      fremd.cleanup();
    }
    expect(await run(t, ['verify', alt])).toBe(0);
    expect(await run(t, ['verify', letzte])).toBe(1);
    expect(stdoutText(t)).toContain(`Vorgängerakte ${path.basename(alt)}: UNGÜLTIG`);
  });

  it('nennt eine fehlende frühere Akte, ohne die vorhandene ungültig zu nennen', async () => {
    const weg = akten()[0];
    renameSync(weg?.sessionDir ?? '', path.join(t.root, 'weggelegt'));
    expect(await run(t, ['verify', SID])).toBe(0);
    expect(stdoutText(t)).toContain(`Vorgängerakte ${weg?.folderName}: nicht im Audit-Ordner`);
  });
});

describe('gleichzeitige Hook-Aufrufe', () => {
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const paketDir = path.resolve(testDir, '..', '..');

  beforeAll(() => {
    // Die Kindprozesse führen dist/ aus, das deshalb zum Quelltext passen muss.
    const tsc = path.resolve(paketDir, '..', '..', 'node_modules', 'typescript', 'bin', 'tsc');
    execFileSync(process.execPath, [tsc, '-b', paketDir], { stdio: 'inherit' });
  }, 120_000);

  /** Startet `auditwall hook` als eigenen Prozess. */
  function hookProzess(): Promise<void> {
    return new Promise((fertig, fehler) => {
      const kind = spawn(process.execPath, [path.join(paketDir, 'dist', 'bin.js'), 'hook'], {
        env: { PATH: process.env['PATH'], AUDITWALL_HOME: t.root },
        stdio: ['pipe', 'ignore', 'inherit'],
      });
      kind.on('error', fehler);
      kind.on('exit', () => fertig());
      kind.stdin.end(
        JSON.stringify({
          session_id: SID,
          cwd: '/home/dev/projekt',
          hook_event_name: 'UserPromptSubmit',
          prompt: 'x',
        }),
      );
    });
  }

  it('legen zusammen nur eine Akte an', async () => {
    await Promise.all(Array.from({ length: 6 }, hookProzess));
    expect(akten()).toHaveLength(1);
    expect(ereignisse(akten()[0])).toHaveLength(6);
    expect(await run(t, ['verify', SID])).toBe(0);
  }, 60_000);

  it('warten, bis ein anderer Aufruf seine Akte angelegt hat, und nehmen dann diese', async () => {
    // Der andere Aufruf: hält die Sperre und legt seine Akte erst kurz danach an.
    const sperre = path.join(t.root, CONFIG_DIR_NAME, SESSION_LOCK_FILE);
    mkdirSync(path.dirname(sperre), { recursive: true });
    writeFileSync(sperre, '', { flag: 'wx' });
    const wartend = hookProzess();
    await new Promise((weiter) => setTimeout(weiter, 1500));
    expect(akten()).toHaveLength(0);
    const anderer = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'unknown' },
      sessionId: SID,
      workspace: 'projekt',
      root: t.root,
    });
    rmSync(sperre);
    await wartend;

    expect(akten().map((akte) => akte.sessionDir)).toEqual([anderer.sessionDir]);
    expect(ereignisse(akten()[0])).toHaveLength(1);
    expect(existsSync(sperre)).toBe(false);
  }, 60_000);
});
