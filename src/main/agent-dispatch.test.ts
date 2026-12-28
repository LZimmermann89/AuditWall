/**
 * Tests der Vertrauensgrenze der PRIVILEGIERTEN Agent-IPC (headless, ohne
 * Electron und ohne echten Prozess-Spawn) — Teil von `npm run verify`.
 *
 * Fokus:
 *   - unbekannter Kanal → unknown_channel,
 *   - ungültige/untergeschobene Felder → `.strict()` fail-closed (validation),
 *   - nicht-allowlisteter projectPath → validation (kein Schreiben),
 *   - kein Pfad-/Stacktrace-Leak in Fehler-/Erfolgsergebnissen,
 *   - Erfolgspfade liefern serialisierbare Ergebnisse.
 */

import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { SessionStore } from '@auditwall/audit-store';

import { handleAgentIpc } from './agent-dispatch.js';
import type { AgentContext } from './agent-service.js';
import { _leereAggregatCache } from './audit-service.js';
import { AGENT_IPC } from '../shared/channels.js';
import type { RawRunningSession } from './process-scan.js';
import type { ProcessScanner } from './process-scan.js';
import type { RecordableProject } from '../shared/types.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const HOOK_SCRIPT = path.join(repoRoot, 'hooks', 'auditwall-hook.mjs');

let root: string;
let projAudit: string;
let laufend: RawRunningSession[];
let geoeffnet: string[];

const scanner: ProcessScanner = {
  listAgentProcesses: () => laufend.map((s) => `${s.pid} claude`).join('\n'),
  processCwd: (pid) => {
    const t = laufend.find((s) => s.pid === pid);
    return t ? `p${pid}\nfcwd\nn${t.projectPath}\n` : null;
  },
};

function ctx(over: Partial<AgentContext> = {}): AgentContext {
  return {
    root,
    nodePath: process.execPath,
    nodeZuAlt: null,
    hookScriptPath: HOOK_SCRIPT,
    scanner,
    openPath: (dir) => geoeffnet.push(dir),
    ...over,
  };
}

function legeSessionAn(cwd: string, sessionId: string): void {
  SessionStore.openSession({
    root,
    cwd,
    workspace: 'default',
    sessionId,
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-opus' },
  });
}

beforeEach(() => {
  _leereAggregatCache();
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-adisp-root-'));
  projAudit = mkdtempSync(path.join(os.tmpdir(), 'auditwall-adisp-proj-'));
  laufend = [];
  geoeffnet = [];
});

afterEach(() => {
  for (const p of [root, projAudit]) {
    rmSync(p, { recursive: true, force: true });
  }
});

describe('handleAgentIpc: fail-closed', () => {
  it('lehnt einen unbekannten Kanal ab', () => {
    const res = handleAgentIpc('auditwall:agent:gibt-es-nicht', {}, ctx());
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe('unknown_channel');
  });

  it('lehnt ein untergeschobenes command/settingsPath-Feld ab (.strict validation)', () => {
    const res = handleAgentIpc(
      AGENT_IPC.setProjectRecording,
      { projectPath: projAudit, enabled: true, command: 'rm -rf /', settingsPath: '/etc/x' },
      ctx(),
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe('validation');
    expect(existsSync(path.join(projAudit, '.claude', 'settings.json'))).toBe(false);
  });

  it('lehnt einen fehlerhaften enabled-Typ ab (validation)', () => {
    const res = handleAgentIpc(
      AGENT_IPC.setProjectRecording,
      { projectPath: projAudit, enabled: 'ja' },
      ctx(),
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe('validation');
  });

  it('lehnt einen NICHT-allowlisteten projectPath ab (validation, kein Schreiben)', () => {
    // projAudit ist weder laufend noch in Audit-Daten → nicht in der Allowlist.
    const res = handleAgentIpc(
      AGENT_IPC.setProjectRecording,
      { projectPath: projAudit, enabled: true },
      ctx(),
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('validation');
      // Kein Pfad-/Stacktrace-Leak in der Meldung.
      expect(res.error.message).not.toContain(projAudit);
      expect(res.error.message).not.toContain(root);
      expect(res.error.message).not.toContain('ProjectNotAllowedError');
    }
    expect(existsSync(path.join(projAudit, '.claude', 'settings.json'))).toBe(false);
  });

  it('openSessionLogFolder verweigert einen Pfad außerhalb der Wurzel (ok, opened:false)', () => {
    const res = handleAgentIpc(AGENT_IPC.openSessionLogFolder, { sessionRef: '../../etc' }, ctx());
    expect(res.ok).toBe(true);
    if (res.ok) expect(res.data).toEqual({ opened: false });
    expect(geoeffnet).toHaveLength(0);
  });
});

describe('handleAgentIpc: Hindernis beim Hook', () => {
  it('gibt weiter, warum sich kein Hook einrichten lässt', () => {
    legeSessionAn(projAudit, 'sess-disp-0009');
    _leereAggregatCache();
    const res = handleAgentIpc(
      AGENT_IPC.setProjectRecording,
      { projectPath: projAudit, enabled: true },
      ctx({ nodePath: null }),
    );
    expect(res).toMatchObject({
      ok: false,
      error: { code: 'hook_unavailable', message: expect.stringContaining('Installiere Node.js') },
    });
  });
});

describe('handleAgentIpc: Erfolgspfade', () => {
  it('setProjectRecording installiert bei allowlistetem Projekt und liefert die Liste', () => {
    legeSessionAn(projAudit, 'sess-disp-0001');
    _leereAggregatCache();
    const res = handleAgentIpc(
      AGENT_IPC.setProjectRecording,
      { projectPath: projAudit, enabled: true },
      ctx(),
    );
    expect(res.ok).toBe(true);
    if (res.ok) {
      const liste = res.data as RecordableProject[];
      expect(liste.find((p) => p.projectPath === path.resolve(projAudit))?.recording).toBe(true);
    }
    expect(existsSync(path.join(projAudit, '.claude', 'settings.json'))).toBe(true);
  });

  it('getRunningAgentSessions/getRecordableProjects/getAppSettings liefern Ergebnisse', () => {
    laufend = [{ pid: 111, projectPath: projAudit }];
    const running = handleAgentIpc(AGENT_IPC.getRunningAgentSessions, {}, ctx());
    expect(running.ok).toBe(true);

    const projects = handleAgentIpc(AGENT_IPC.getRecordableProjects, {}, ctx());
    expect(projects.ok).toBe(true);

    const settings = handleAgentIpc(AGENT_IPC.getAppSettings, {}, ctx());
    expect(settings.ok).toBe(true);
    if (settings.ok) expect(settings.data).toEqual({ autoOpenLogFolderOnFinalize: true });

    const set = handleAgentIpc(AGENT_IPC.setAutoOpenLogFolder, { enabled: false }, ctx());
    expect(set.ok).toBe(true);
    if (set.ok) expect(set.data).toEqual({ autoOpenLogFolderOnFinalize: false });
  });

  it('neutralisiert einen Installer-Fehler bei kaputter settings.json ohne Leak', () => {
    legeSessionAn(projAudit, 'sess-disp-0002');
    _leereAggregatCache();
    // Kaputtes settings.json → Installer wirft → Dispatcher neutralisiert.
    const claudeDir = path.join(projAudit, '.claude');
    mkdirSync(claudeDir, { recursive: true });
    writeFileSync(path.join(claudeDir, 'settings.json'), '{ kaputt', 'utf8');

    const res = handleAgentIpc(
      AGENT_IPC.setProjectRecording,
      { projectPath: projAudit, enabled: true },
      ctx(),
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('error');
      expect(res.error.message).not.toContain(projAudit);
      expect(res.error.message).not.toContain('HookSettingsError');
    }
  });
});
