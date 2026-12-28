import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  SCHEMA_VERSION,
  SessionStore,
  ensureKeyPair,
  newEventId,
  type AuditEventInput,
} from '@auditwall/audit-store';
import { encryptRaw, writeVaultBlob } from '@auditwall/redactor';

import { collectDeveloperExport, DEV_EXPORT_INDEX_FILENAME } from './dev-export.js';

let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-dev-'));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function base(sessionId: string, typ: AuditEventInput['event_type']): AuditEventInput {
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

function sessionMitBelegen(withRawVault = false, abschliessen = true): string {
  ensureKeyPair(root);
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    sessionId: 'sess-dev-1',
    cwd: '/tmp/projekt',
    workspace: 'firma-x',
    root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  const sid = store.sessionId;
  store.appendEvent(base(sid, 'session.start'));
  const evId = newEventId();
  writeFileSync(
    path.join(store.sessionDir, 'evidence', 'diffs', `${evId}.diff`),
    '--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y\n',
    'utf8',
  );
  writeFileSync(
    path.join(store.sessionDir, 'evidence', 'command-output', 'npm-test.txt'),
    '12 passed, 1 failed\n',
    'utf8',
  );
  if (withRawVault) {
    writeVaultBlob(store.sessionDir, newEventId(), encryptRaw('sehr geheim', 'passphrase123'));
  }
  if (!abschliessen) return store.sessionDir;
  store.appendEvent(base(sid, 'session.end'));
  store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  return store.sessionDir;
}

describe('collectDeveloperExport', () => {
  it('sammelt Kern-Dateien, Diffs, Command-Outputs und ein INDEX.md', () => {
    const dir = sessionMitBelegen();
    const { paths } = collectDeveloperExport(dir);
    expect(paths).toContain('events.jsonl');
    expect(paths).toContain('session.md');
    expect(paths).toContain('manifest.json');
    expect(paths).toContain('hash-chain.jsonl');
    expect(paths).toContain(DEV_EXPORT_INDEX_FILENAME);
    expect(paths.some((p) => p.startsWith('evidence/diffs/'))).toBe(true);
    expect(paths.some((p) => p.startsWith('evidence/command-output/'))).toBe(true);
  });

  it('liefert die Timeline auch zu einer laufenden Sitzung', () => {
    const text = (dir: string): string =>
      Buffer.from(
        collectDeveloperExport(dir).entries.find((e) => e.path === 'session.md')?.bytes ?? [],
      ).toString('utf8');
    const laufend = sessionMitBelegen(false, false);
    expect(text(laufend)).toContain('Session gestartet');
    expect(text(laufend)).toContain('> Zwischenstand:');
    const fertig = sessionMitBelegen();
    expect(text(fertig)).toBe(readFileSync(path.join(fertig, 'session.md'), 'utf8'));
  });

  it('schließt den Rohdaten-Tresor HART aus (Redaction by default)', () => {
    const dir = sessionMitBelegen(true);
    const { paths } = collectDeveloperExport(dir);
    expect(paths.some((p) => p.startsWith('evidence/snapshots/raw-vault/'))).toBe(false);
  });

  it('das INDEX.md nennt die Dateien und „keine Daten übertragen“', () => {
    const dir = sessionMitBelegen();
    const { entries } = collectDeveloperExport(dir);
    const index = entries.find((e) => e.path === DEV_EXPORT_INDEX_FILENAME);
    const text = Buffer.from(index!.bytes).toString('utf8');
    expect(text).toContain('events.jsonl');
    expect(text).toContain('keine Daten übertragen');
  });

  it('ist robust, wenn Belege fehlen (kein Absturz)', () => {
    // Ordner ohne evidence-Dateien: nur die Kern-Dateien + INDEX.
    const dir = sessionMitBelegen();
    rmSync(path.join(dir, 'evidence'), { recursive: true, force: true });
    const { paths } = collectDeveloperExport(dir);
    expect(paths).toContain('events.jsonl');
    expect(paths).toContain(DEV_EXPORT_INDEX_FILENAME);
    expect(paths.some((p) => p.startsWith('evidence/'))).toBe(false);
  });
});
