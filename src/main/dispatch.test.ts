/**
 * Integrationstests der IPC-Vertrauensgrenze (ohne Electron-Fenster):
 * Zod-Validierung, Pfad-Containment, Datenlesen und Manipulationserkennung
 * gegen ein temporäres Audit-Verzeichnis.
 */

import { readFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { SESSION_FILES } from '@auditwall/audit-store';

import { IPC } from '../shared/channels.js';
import type { BelegInfo, SessionDetail, SessionListItem, VerifyResult } from '../shared/types.js';
import { handleIpc, type DispatchDeps } from './dispatch.js';
import { baueSession } from './testing.js';

let root: string;
let deps: DispatchDeps;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-ipc-'));
  deps = {
    root,
    beleg: {
      productVersion: '0.1.0-test',
      installationsPfad: '/app',
      home: root,
      cwd: root,
      buildHash: null,
    },
  };
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('handleIpc: Vertrauensgrenze', () => {
  it('lehnt einen unbekannten Kanal ab', () => {
    const res = handleIpc('auditwall:gibt-es-nicht', {}, deps);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('unknown_channel');
    }
  });

  it('lehnt eine ungültige Eingabe ab (Zod)', () => {
    const res = handleIpc(IPC.getSession, {}, deps);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('validation');
    }
  });

  it('lehnt einen Pfad-Ausbruch als Referenz ab (fail-closed)', () => {
    baueSession(root, { sessionId: 'known-1' });
    const res = handleIpc(IPC.getSession, { ref: '../../etc' }, deps);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('not_found');
    }
  });
});

describe('handleIpc: Datenlesen', () => {
  it('listSessions liefert die vorhandene Session', () => {
    baueSession(root, { sessionId: 'known-1', anzahl: 3 });
    const res = handleIpc(IPC.listSessions, { workspace: null }, deps);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const liste = res.data as SessionListItem[];
      expect(liste).toHaveLength(1);
      expect(liste[0]?.sessionId).toBe('known-1');
      expect(liste[0]?.chainValid).toBe(true);
      expect(liste[0]?.eventCount).toBe(3);
    }
  });

  it('getSession liefert die Kopfdaten', () => {
    baueSession(root, { sessionId: 'known-1', finalisieren: true });
    const res = handleIpc(IPC.getSession, { ref: 'known-1' }, deps);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const detail = res.data as SessionDetail;
      expect(detail.sessionId).toBe('known-1');
      expect(detail.agentName).toBe('claude-code');
      expect(detail.chainValid).toBe(true);
      expect(detail.finalized).toBe(true);
    }
  });

  it('verifySession meldet eine unveränderte Session als gültig', () => {
    baueSession(root, { sessionId: 'known-1', finalisieren: true });
    const res = handleIpc(IPC.verifySession, { ref: 'known-1' }, deps);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const verify = res.data as VerifyResult;
      expect(verify.valid).toBe(true);
    }
  });

  it('verifySession meldet eine manipulierte Session als ungültig', () => {
    const sessionDir = baueSession(root, { sessionId: 'known-1' });
    const eventsPfad = path.join(sessionDir, SESSION_FILES.events);
    const manipuliert = readFileSync(eventsPfad, 'utf8').replace(
      'Die KI hat Tests ausgeführt.',
      'MANIPULIERT',
    );
    writeFileSync(eventsPfad, manipuliert, 'utf8');

    const res = handleIpc(IPC.verifySession, { ref: 'known-1' }, deps);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect((res.data as VerifyResult).valid).toBe(false);
    }

    // Auch die Liste weist die Kette nun als ungültig aus.
    const liste = handleIpc(IPC.listSessions, { workspace: null }, deps);
    if (liste.ok) {
      expect((liste.data as SessionListItem[])[0]?.chainValid).toBe(false);
    }
  });

  it('getBelegInfo liefert die Kernfelder (kein Port, Free-Forever)', () => {
    baueSession(root, { sessionId: 'known-1' });
    const res = handleIpc(IPC.getBelegInfo, {}, deps);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const beleg = res.data as BelegInfo;
      expect(beleg.portOffen).toBe(false);
      expect(beleg.produktVersion).toBe('0.1.0-test');
      expect(beleg.freeForeverHinweis).toContain('Keine Lizenz');
      expect(beleg.hashKette.sessions).toBe(1);
    }
  });

  it('getWorkspaces liefert die Workspaces', () => {
    baueSession(root, { sessionId: 's1', workspace: 'firma-x' });
    const res = handleIpc(IPC.getWorkspaces, {}, deps);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.data).toEqual([{ name: 'firma-x', sessionCount: 1 }]);
    }
  });
});
