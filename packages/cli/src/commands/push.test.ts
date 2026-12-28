import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  SCHEMA_VERSION,
  SessionStore,
  ensureKeyPair,
  newEventId,
  type AuditEventInput,
} from '@auditwall/audit-store';

import { makeTestCtx, run, stdoutText, stderrText, type TestCtx } from '../testing/helpers.js';

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
  ensureKeyPair(t.root);
});
afterEach(() => {
  t.cleanup();
});

function ev(sessionId: string, typ: AuditEventInput['event_type']): AuditEventInput {
  return {
    schema_version: SCHEMA_VERSION,
    event_id: newEventId(),
    event_type: typ,
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-opus' },
    session: { session_id: sessionId, cwd: '/tmp/projekt' },
    time: { observed_at: '2026-07-05T12:00:00.000Z' },
    risk: { score: 0, level: 'none', signals: [] },
    explanation: { summary: 'Testereignis.', basis: ['event_type'] },
  };
}

function makeSession(opts: { sessionId: string; workspace: string; finalize?: boolean }): string {
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-opus' },
    sessionId: opts.sessionId,
    cwd: '/tmp/projekt',
    workspace: opts.workspace,
    root: t.root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  store.appendEvent(ev(store.sessionId, 'session.start'));
  if (opts.finalize !== false) {
    store.appendEvent(ev(store.sessionId, 'session.end'));
    store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  }
  return store.sessionDir;
}

describe('auditwall push', () => {
  it('pusht alle finalisierten Sessions mit korrektem Namen (Exit 0)', async () => {
    makeSession({ sessionId: 'sess-a', workspace: 'projekt-alpha' });
    makeSession({ sessionId: 'sess-b', workspace: 'projekt-beta' });
    const ziel = path.join(t.root, 'geteilt');

    const code = await run(t, ['push', ziel, '--all']);
    expect(code).toBe(0);

    const dateien = readdirSync(ziel).sort();
    expect(dateien).toHaveLength(2);
    // <workspace>__<machineHash8>__<sessionId>.zip
    expect(dateien[0]).toMatch(/^projekt-alpha__[0-9a-f]{8}__sess-a\.zip$/);
    expect(dateien[1]).toMatch(/^projekt-beta__[0-9a-f]{8}__sess-b\.zip$/);
    expect(stdoutText(t)).toMatch(/2 gepusht/);
    expect(stdoutText(t)).toMatch(/Schlüssel-Fingerprint/);
    expect(stdoutText(t)).toMatch(/nur Dateien in den Ziel-Ordner geschrieben/);
  });

  it('veröffentlicht atomar und hinterlässt keine Temp-Dateien im Zielordner', async () => {
    makeSession({ sessionId: 'sess-a', workspace: 'projekt-alpha' });
    const ziel = path.join(t.root, 'geteilt');

    const code = await run(t, ['push', ziel, '--all']);
    expect(code).toBe(0);

    // Nur das fertige .zip liegt im Ordner — keine .tmp-Reste der atomaren Schreibweise.
    const dateien = readdirSync(ziel);
    expect(dateien).toHaveLength(1);
    expect(dateien.every((n) => n.endsWith('.zip'))).toBe(true);
    expect(dateien.some((n) => n.includes('.tmp-'))).toBe(false);
  });

  it('pusht eine einzelne Session via --session', async () => {
    makeSession({ sessionId: 'sess-a', workspace: 'projekt-alpha' });
    makeSession({ sessionId: 'sess-b', workspace: 'projekt-beta' });
    const ziel = path.join(t.root, 'geteilt');

    const code = await run(t, ['push', ziel, '--session', 'sess-b']);
    expect(code).toBe(0);
    const dateien = readdirSync(ziel);
    expect(dateien).toHaveLength(1);
    expect(dateien[0]).toMatch(/sess-b\.zip$/);
  });

  it('ist idempotent: erneutes Pushen überspringt identische Packs', async () => {
    makeSession({ sessionId: 'sess-a', workspace: 'projekt-alpha' });
    const ziel = path.join(t.root, 'geteilt');

    await run(t, ['push', ziel, '--all']);
    t.stdoutLines.length = 0;
    const code = await run(t, ['push', ziel, '--all']);
    expect(code).toBe(0);
    expect(stdoutText(t)).toMatch(/übersprungen/);
    expect(stdoutText(t)).toMatch(/0 gepusht, 1 übersprungen/);
  });

  it('überschreibt ein fremdes, abweichendes Pack NICHT (Konflikt)', async () => {
    const sessionDir = makeSession({ sessionId: 'sess-a', workspace: 'projekt-alpha' });
    const manifest = JSON.parse(readFileSync(path.join(sessionDir, 'manifest.json'), 'utf8'));
    const mh = manifest.machine_name.slice('sha256:'.length, 'sha256:'.length + 8);
    const ziel = path.join(t.root, 'geteilt');
    mkdirSync(ziel, { recursive: true });
    // Fremdes Pack gleichen Namens vorab ablegen.
    const fremdName = `projekt-alpha__${mh}__sess-a.zip`;
    writeFileSync(path.join(ziel, fremdName), Buffer.from('fremder inhalt'));

    const code = await run(t, ['push', ziel, '--all']);
    expect(code).toBe(0);
    expect(stdoutText(t)).toMatch(/KONFLIKT/);
    expect(stdoutText(t)).toMatch(/1 Konflikt/);
    // Der fremde Inhalt bleibt unangetastet.
    expect(readFileSync(path.join(ziel, fremdName), 'utf8')).toBe('fremder inhalt');
  });

  it('lehnt eine nicht finalisierte Session ab (Exit 2)', async () => {
    makeSession({ sessionId: 'sess-open', workspace: 'projekt-alpha', finalize: false });
    const ziel = path.join(t.root, 'geteilt');
    const code = await run(t, ['push', ziel, '--session', 'sess-open']);
    expect(code).toBe(2);
    expect(stderrText(t)).toMatch(/nicht finalisiert|versiegelt/i);
  });

  it('meldet fehlenden Ziel-Ordner als Bedienungsfehler (Exit 2)', async () => {
    const code = await run(t, ['push']);
    expect(code).toBe(2);
    expect(stderrText(t)).toMatch(/Ziel-Ordner angeben/);
  });

  it('verlangt --all oder --session (Exit 2)', async () => {
    const ziel = path.join(t.root, 'geteilt');
    const code = await run(t, ['push', ziel]);
    expect(code).toBe(2);
    expect(stderrText(t)).toMatch(/--all|--session/);
  });

  it('meldet ehrlich, wenn es nichts (Finalisiertes) zu pushen gibt', async () => {
    makeSession({ sessionId: 'sess-open', workspace: 'projekt-alpha', finalize: false });
    const ziel = path.join(t.root, 'geteilt');
    const code = await run(t, ['push', ziel, '--all']);
    expect(code).toBe(0);
    expect(stdoutText(t)).toMatch(/nichts zu pushen|Keine finalisierten/);
  });
});
