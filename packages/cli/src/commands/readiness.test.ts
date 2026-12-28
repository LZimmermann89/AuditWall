import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  SCHEMA_VERSION,
  SessionStore,
  ensureKeyPair,
  newEventId,
  type AuditEventInput,
} from '@auditwall/audit-store';

import { makeTestCtx, run, stdoutText, type TestCtx } from '../testing/helpers.js';

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
});
afterEach(() => {
  t.cleanup();
});

function ev(sessionId: string, typ: AuditEventInput['event_type']): AuditEventInput {
  return {
    schema_version: SCHEMA_VERSION,
    event_id: newEventId(),
    event_type: typ,
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    session: { session_id: sessionId, cwd: '/tmp/projekt' },
    time: { observed_at: '2026-07-05T12:00:00.000Z' },
    risk: { score: 0, level: 'none', signals: [] },
    explanation: { summary: 'Testereignis.', basis: ['event_type'] },
  };
}

function makeSession(id: string, workspace: string, risky = false): string {
  ensureKeyPair(t.root);
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    sessionId: id,
    cwd: '/tmp/projekt',
    workspace,
    root: t.root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  store.appendEvent(ev(store.sessionId, 'session.start'));
  if (risky) {
    store.appendEvent({
      ...ev(store.sessionId, 'tool.post'),
      tool: { name: 'Bash', input_redacted: { command: 'rm -rf /' }, response_redacted: {} },
      risk: { score: 9, level: 'critical', signals: ['destruktiv:rm-rf-root'] },
    });
  }
  store.appendEvent(ev(store.sessionId, 'session.end'));
  store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  return store.sessionDir;
}

describe('auditwall readiness', () => {
  it('aggregiert über alle Sessions und schreibt den Markdown-Report (Exit 0)', async () => {
    makeSession('s1', 'firma-x', true);
    makeSession('s2', 'firma-y');
    const code = await run(t, ['readiness']);
    expect(code).toBe(0);
    const ausgabe = stdoutText(t);
    expect(ausgabe).toMatch(/Auditierte Sessions: 2/);
    expect(ausgabe).toMatch(/keine Daten übertragen/);
    const mdPfad = path.join(t.root, 'readiness-report.md');
    expect(existsSync(mdPfad)).toBe(true);
    const md = readFileSync(mdPfad, 'utf8');
    expect(md).toContain('Audit-Readiness-Report');
    expect(md).toContain('Dieser Report wurde lokal erstellt. Es wurden keine Daten übertragen.');
  });

  it('filtert nach Workspace und schreibt optional HTML', async () => {
    makeSession('s1', 'firma-x', true);
    makeSession('s2', 'firma-y');
    const code = await run(t, ['readiness', 'firma-x', '--html']);
    expect(code).toBe(0);
    expect(stdoutText(t)).toMatch(/Auditierte Sessions: 1/);
    const htmlPfad = path.join(t.root, 'readiness-report-firma-x.html');
    expect(existsSync(htmlPfad)).toBe(true);
    const html = readFileSync(htmlPfad, 'utf8');
    expect(html).not.toMatch(/https?:\/\//);
    expect(html).toContain('firma-x');
  });

  it('ist robust ohne Sessions (Exit 0, leerer Report)', async () => {
    const code = await run(t, ['readiness']);
    expect(code).toBe(0);
    expect(stdoutText(t)).toMatch(/Auditierte Sessions: 0/);
  });
});
