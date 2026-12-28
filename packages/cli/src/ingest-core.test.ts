/**
 * Tests der gemeinsamen Ingest-Kernlogik (ingest-core.ts) — die von `ingest`
 * UND `hook` genutzt wird. Fokus auf die neuen Fähigkeiten:
 * enrich-Callback, Event-ID-Vorgabe, sekundäre Nachweise (hook_config_hash,
 * repo_hash) beim Öffnen einer Session, Workspace-Bereinigung.
 */

import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { ensureConfig, listSessions } from '@auditwall/audit-store';

import { ingestRawEvent, sanitizeWorkspace } from './ingest-core.js';
import { parseRawIngestEvent } from './raw-event.js';

let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-core-'));
  ensureConfig(root);
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function baseOptions(overrides: Record<string, unknown> = {}) {
  return {
    root,
    workspace: 'ws',
    requestedSessionId: 'sid-1',
    configMode: 2 as const,
    toolVersion: 'test',
    cwd: '/tmp/projekt',
    ...overrides,
  };
}

describe('sanitizeWorkspace', () => {
  it('bereinigt unerlaubte Zeichen und fällt auf "default" zurück', () => {
    expect(sanitizeWorkspace('Firma X')).toBe('Firma-X');
    expect(sanitizeWorkspace('  ///  ')).toBe('default');
    expect(sanitizeWorkspace('gut_1.2-3')).toBe('gut_1.2-3');
  });
});

describe('ingestRawEvent: Session-Anlage & sekundäre Nachweise', () => {
  it('öffnet eine neue Session bei session.start und schreibt hook_config_hash + repo_hash', () => {
    const raw = parseRawIngestEvent({
      event_type: 'session.start',
      session_id: 'sid-1',
      agent: { name: 'claude-code', version: '1.0', model: 'opus' },
    });
    const ergebnis = ingestRawEvent(
      raw,
      baseOptions({ hookConfigHash: 'sha256:abc', repoHash: 'deadbeef' }),
    );
    expect(ergebnis.openedNew).toBe(true);
    expect(ergebnis.finalized).toBe(false);

    const manifest = JSON.parse(
      readFileSync(path.join(ergebnis.sessionDir, 'manifest.json'), 'utf8'),
    ) as { hook_config_hash: string | null; repo_hash: string | null };
    expect(manifest.hook_config_hash).toBe('sha256:abc');
    expect(manifest.repo_hash).toBe('deadbeef');
  });

  it('verwendet eine vorgegebene Event-ID', () => {
    const raw = parseRawIngestEvent({ event_type: 'session.start', session_id: 'sid-1' });
    const ergebnis = ingestRawEvent(
      raw,
      baseOptions({ eventId: 'evt_01ARZ3NDEKTSV4RRFFQ69G5FAV' }),
    );
    expect(ergebnis.event.event_id).toBe('evt_01ARZ3NDEKTSV4RRFFQ69G5FAV');
  });
});

describe('ingestRawEvent: enrich-Callback', () => {
  it('lässt den Callback das Rohevent VOR der Redaktion anreichern (Git-Felder landen im Event)', () => {
    ingestRawEvent(
      parseRawIngestEvent({ event_type: 'session.start', session_id: 'sid-2' }),
      baseOptions({ requestedSessionId: 'sid-2' }),
    );

    const raw = parseRawIngestEvent({
      event_type: 'tool.post',
      session_id: 'sid-2',
      tool: { name: 'Edit', input: { file_path: 'a.txt' }, response: { success: true } },
    });
    const ergebnis = ingestRawEvent(
      raw,
      baseOptions({
        requestedSessionId: 'sid-2',
        enrich: ({
          rawEvent,
          sessionDir,
          eventId,
        }: {
          rawEvent: typeof raw;
          sessionDir: string;
          eventId: string;
        }) => {
          expect(typeof sessionDir).toBe('string');
          expect(eventId).toMatch(/^evt_/);
          rawEvent.git = {
            repo_root: '/tmp/projekt',
            branch: 'main',
            head_before: 'aaa',
            head_after: 'bbb',
            diff_ref: `evidence/diffs/${eventId}.diff`,
          };
        },
      }),
    );

    const event = JSON.parse(
      (readFileSync(path.join(ergebnis.sessionDir, 'events.jsonl'), 'utf8')
        .split('\n')
        .filter(Boolean)
        .pop() ?? '') as string,
    ) as { git?: { branch: string; diff_ref: string } };
    expect(event.git?.branch).toBe('main');
    expect(event.git?.diff_ref).toBe(`evidence/diffs/${ergebnis.event.event_id}.diff`);
  });
});

describe('ingestRawEvent: Finalisierung', () => {
  it('finalisiert bei session.end', () => {
    ingestRawEvent(
      parseRawIngestEvent({ event_type: 'session.start', session_id: 'sid-3' }),
      baseOptions({ requestedSessionId: 'sid-3' }),
    );
    const ergebnis = ingestRawEvent(
      parseRawIngestEvent({ event_type: 'session.end', session_id: 'sid-3' }),
      baseOptions({ requestedSessionId: 'sid-3' }),
    );
    expect(ergebnis.finalized).toBe(true);
    const sessions = listSessions(root);
    expect(sessions[0]?.manifest?.finalized_at).not.toBeNull();
  });
});

describe('ingestRawEvent: Pfade und Aufrufkennung', () => {
  const aufnehmen = (felder: Record<string, unknown>): ReturnType<typeof ingestRawEvent> =>
    ingestRawEvent(
      parseRawIngestEvent({ event_type: 'session.start', session_id: 'sid-1', ...felder }),
      baseOptions(),
    );

  it('lässt den Pfad der Mitschrift lesbar und zählt ihn nicht als Fund', () => {
    const pfad = '/Users/x/.claude/projects/-Users-x/0f3c9a1e-77b2-4d0e-9c1f-5a2b7d6e8f90.jsonl';
    const ergebnis = aufnehmen({ transcript_path: pfad });
    expect(ergebnis.event.session.transcript_path).toBe(pfad);
    expect(ergebnis.findings).toEqual([]);
  });

  it('macht ein echtes Zugangstoken auch im Pfad unkenntlich', () => {
    const token = `ghp_${'a1B2c3D4e5'.repeat(4)}`.slice(0, 40);
    const ergebnis = aufnehmen({ transcript_path: `/tmp/${token}/lauf.jsonl` });
    expect(JSON.stringify(ergebnis.event)).not.toContain(token);
    expect(ergebnis.findings.length).toBeGreaterThan(0);
  });

  it('speichert Kennungen von Claude lesbar und fremde nur als Hash', () => {
    const mitKennung = (use_id: string): string | undefined =>
      aufnehmen({ event_type: 'tool.pre', tool: { name: 'Bash', input: {}, use_id } }).event.tool
        ?.use_id;
    expect(mitKennung('toolu_01Qw7Lr5Xk2Vb9Tn4Hs8Jc31')).toBe('toolu_01Qw7Lr5Xk2Vb9Tn4Hs8Jc31');
    const fremd = mitKennung('mein-passwort-123');
    expect(fremd).toMatch(/^ref_[0-9a-f]{24}$/);
    expect(mitKennung('mein-passwort-123')).toBe(fremd);
  });
});
