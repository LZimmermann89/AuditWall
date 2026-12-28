import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  SCHEMA_VERSION,
  SessionStore,
  ensureKeyPair,
  loadSession,
  newEventId,
  type AuditEventInput,
} from '@auditwall/audit-store';

import {
  buildForensicExport,
  forensicFieldMappingMarkdown,
  ECS_JSONL_FILENAME,
  toEcsRecord,
} from './forensic-export.js';

let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-ecs-'));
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

/** Kommando mit Injektionsversuch (Anführungszeichen + Zeilenumbruch + Fake-JSON). */
const BOESES_KOMMANDO = 'echo "x"\n{"@timestamp":"1970","event":{"action":"gefälscht"}}';

function session(): string {
  ensureKeyPair(root);
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    sessionId: 'sess-ecs-1',
    cwd: '/tmp/projekt',
    workspace: 'firma-x',
    root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  const sid = store.sessionId;
  store.appendEvent(base(sid, 'session.start'));
  store.appendEvent({
    ...base(sid, 'tool.post'),
    tool: {
      name: 'Edit',
      input_redacted: { file_path: '/tmp/projekt/a.ts' },
      response_redacted: {},
    },
  });
  store.appendEvent({
    ...base(sid, 'tool.post'),
    tool: { name: 'Bash', input_redacted: { command: BOESES_KOMMANDO }, response_redacted: {} },
    risk: { score: 3, level: 'medium', signals: ['ausgabe'] },
  });
  store.appendEvent({
    ...base(sid, 'tool.post'),
    tool: { name: 'mcp__github__create_issue', input_redacted: {}, response_redacted: {} },
  });
  store.appendEvent(base(sid, 'session.end'));
  store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  return store.sessionDir;
}

describe('buildForensicExport: ECS-Felder', () => {
  it('erzeugt eine ECS-Zeile je Event mit korrekten Feldnamen', () => {
    const { events, manifest } = loadSession(session());
    const out = buildForensicExport(events, manifest);
    const zeilen = out.jsonl.trimEnd().split('\n');
    expect(zeilen.length).toBe(events.length);
    const records = zeilen.map((z) => JSON.parse(z));
    for (const r of records) {
      expect(typeof r['@timestamp']).toBe('string');
      expect(typeof r.event.action).toBe('string');
      expect(r.agent.name).toBe('claude-code');
    }
    // event.category für tool.post = process.
    const toolRec = records.find((r) => r.event.action === 'tool.post');
    expect(toolRec.event.category).toContain('process');
    // process.command_line + file.path vorhanden.
    expect(records.some((r) => r.process?.command_line !== undefined)).toBe(true);
    expect(records.some((r) => r.file?.path === '/tmp/projekt/a.ts')).toBe(true);
    // MCP-Server → service.name.
    expect(records.some((r) => r.service?.name === 'github')).toBe(true);
  });

  it('ist injektionssicher: Kommando-Inhalt bleibt String-WERT und bricht die Zeile nicht', () => {
    const { events, manifest } = loadSession(session());
    const out = buildForensicExport(events, manifest);
    const zeilen = out.jsonl.trimEnd().split('\n');
    // Jede Zeile ist ein EIGENSTÄNDIGES JSON-Objekt (kein durch \n injiziertes Fake-Record).
    expect(zeilen.length).toBe(events.length);
    for (const z of zeilen) {
      expect(() => JSON.parse(z)).not.toThrow();
    }
    // Das gefälschte "action":"gefälscht" darf NUR als String-Wert vorkommen,
    // nie als geparstes event.action eines Records.
    const records = zeilen.map((z) => JSON.parse(z));
    expect(records.every((r) => r.event.action !== 'gefälscht')).toBe(true);
    const bashRec = records.find((r) => r.process?.command_line !== undefined);
    expect(bashRec.process.command_line).toContain('gefälscht');
  });

  it('ist deterministisch (kein Date.now)', () => {
    const { events, manifest } = loadSession(session());
    const a = buildForensicExport(events, manifest);
    const b = buildForensicExport(events, manifest);
    expect(a.jsonl).toBe(b.jsonl);
    expect(a.hashManifest).toBe(b.hashManifest);
  });
});

describe('buildForensicExport: Hash-Manifest', () => {
  it('enthält einen SHA-256 je Zeile und über die Gesamtdatei: nachrechenbar', () => {
    const { events, manifest } = loadSession(session());
    const out = buildForensicExport(events, manifest);
    const manifestObj = JSON.parse(out.hashManifest);
    expect(manifestObj.algorithm).toBe('sha256');
    expect(manifestObj.file).toBe(ECS_JSONL_FILENAME);
    expect(manifestObj.line_count).toBe(events.length);

    // Datei-Hash nachrechnen.
    const fileHash = createHash('sha256').update(Buffer.from(out.jsonl, 'utf8')).digest('hex');
    expect(manifestObj.file_sha256).toBe(fileHash);

    // Zeilen-Hashes nachrechnen.
    const zeilen = out.jsonl.trimEnd().split('\n');
    manifestObj.lines.forEach((eintrag: { n: number; sha256: string }, i: number) => {
      const erwartet = createHash('sha256')
        .update(Buffer.from(zeilen[i] as string, 'utf8'))
        .digest('hex');
      expect(eintrag.sha256).toBe(erwartet);
      expect(eintrag.n).toBe(i + 1);
    });
  });

  it('erkennt eine Manipulation: geänderte Zeile → abweichender Hash', () => {
    const { events, manifest } = loadSession(session());
    const out = buildForensicExport(events, manifest);
    const manifestObj = JSON.parse(out.hashManifest);
    const zeilen = out.jsonl.trimEnd().split('\n');
    const manipuliert = (zeilen[0] as string).replace('claude-code', 'boeser-agent');
    const neuerHash = createHash('sha256').update(Buffer.from(manipuliert, 'utf8')).digest('hex');
    expect(neuerHash).not.toBe(manifestObj.lines[0].sha256);
  });
});

describe('toEcsRecord: Ausgang', () => {
  const tool = { name: 'Bash', input_redacted: { command: 'x' }, response_redacted: {} };
  const verweis = newEventId();

  /** `event.type` und `event.outcome` eines einzelnen Ereignisses. */
  function lage(typ: AuditEventInput['event_type'], felder: Partial<AuditEventInput> = {}) {
    const { manifest } = loadSession(session());
    const integrity = { prev_event_hash: 'sha256:0', event_hash: 'sha256:0' };
    const satz = toEcsRecord({ ...base('s', typ), ...felder, integrity }, manifest, 0);
    const { type, outcome, kind } = satz['event'] as Record<string, unknown>;
    return { type, outcome, kind };
  }

  it.each([
    ['tool.pre', { tool }, ['start'], 'unknown', 'event'],
    ['tool.post', { tool }, ['info'], 'success', 'event'],
    ['tool.error', { tool }, ['error'], 'failure', 'event'],
    ['approval.requested', { tool }, ['info'], 'unknown', 'event'],
    // Ältere Akten: eine Bitte um Freigabe, keine Ablehnung.
    ['approval.blocked', { tool }, ['info'], 'unknown', 'event'],
    ['approval.blocked', { tool: { ...tool, use_id: 'a' } }, ['denied'], 'failure', 'alert'],
  ] as const)('%s', (typ, felder, type, outcome, kind) => {
    const erhalten = lage(typ, felder);
    expect(erhalten.outcome).toBe(outcome);
    expect(erhalten.kind).toBe(kind);
    if (typ.startsWith('approval')) expect(erhalten.type).toEqual(type);
  });

  it('eine Regelprüfung ist nur dann ein Fehlschlag, wenn sie gesperrt hat', () => {
    const regel = (action: 'allow' | 'block', enforced: boolean) =>
      lage('policy.decision', { policy: { action, enforced, event_ref: verweis } });
    expect(regel('allow', false).outcome).toBe('unknown');
    expect(regel('block', false).outcome).toBe('unknown');
    expect(regel('block', true)).toMatchObject({ outcome: 'failure', type: ['denied'] });
  });
});

describe('forensicFieldMappingMarkdown', () => {
  it('dokumentiert das Mapping und nennt CEF/OTel als nicht erzeugte Formate', () => {
    const md = forensicFieldMappingMarkdown();
    expect(md).toContain('@timestamp');
    expect(md).toContain('event.action');
    expect(md).toContain('process.command_line');
    expect(md).toContain('file.path');
    expect(md).toContain('event.outcome');
    expect(md).toContain('auditwall.policy.*');
    expect(md).toContain('auditwall.start.*');
    expect(md).toContain('CEF');
    expect(md).toContain('OTel');
    expect(md).toContain('keine Daten übertragen');
  });
});

describe('buildForensicExport: Robustheit', () => {
  it('liefert leeres JSONL und line_count 0 bei keinen Events', () => {
    const { manifest } = loadSession(session());
    const out = buildForensicExport([], manifest);
    expect(out.jsonl).toBe('');
    expect(out.lineCount).toBe(0);
    expect(JSON.parse(out.hashManifest).line_count).toBe(0);
  });

  it('bleibt bei sehr vielen Events linear (kein O(n²))', () => {
    const { events, manifest } = loadSession(session());
    const viele = Array.from({ length: 20_000 }, (_, i) => events[i % events.length]!);
    const start = Date.now();
    const out = buildForensicExport(viele, manifest);
    expect(Date.now() - start).toBeLessThan(3000);
    expect(out.lineCount).toBe(20_000);
  });
});
