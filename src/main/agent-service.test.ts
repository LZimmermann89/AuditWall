/**
 * Tests der PRIVILEGIERTEN Agent-Service-Logik (OS-Prozess-Erkennung +
 * Projekt-Aufzeichnung + Log-Ordner) — headless, ohne Electron und ohne echten
 * Prozess-Spawn (injizierter Scanner/Öffner). Teil von `npm run verify`.
 *
 * Fokus (die drei neuen Vertrauensgrenzen):
 *   - Allowlist-Vereinigung (laufende Sessions + Audit-cwd) korrekt,
 *   - setProjectRecording lehnt einen NICHT-allowlisteten projectPath fail-closed
 *     ab (KEIN Schreiben) und installiert/deinstalliert bei erlaubtem Projekt
 *     (Projekt-Scope, node-Kommando, Merge/Backup),
 *   - openSessionLogFolder öffnet NUR innerhalb der Wurzel und verweigert
 *     Pfade außerhalb (Öffner nicht aufgerufen); kein Pfad-Leak im Ergebnis,
 *   - App-Einstellungen (Auto-Öffnen) contained gelesen/geschrieben.
 */

import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { SessionStore } from '@auditwall/audit-store';
import { hooksInstalled } from '@auditwall/audit-store';

import {
  getAppSettings,
  listRecordableProjects,
  listRunningAgentSessions,
  openSessionLogFolder,
  setAutoOpenLogFolder,
  setProjectRecording,
  ProjectNotAllowedError,
  type AgentContext,
} from './agent-service.js';
import type { ProcessScanner, RawRunningSession } from './process-scan.js';
import { _leereAggregatCache } from './audit-service.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const HOOK_SCRIPT = path.join(repoRoot, 'hooks', 'auditwall-hook.mjs');

let root: string;
let projRunning: string;
let projAudit: string;
let geoeffnet: string[];
let laufend: RawRunningSession[];

/** Scanner-Attrappe: liefert die in `laufend` gesetzten Sessions (kein Spawn). */
const fakeScanner: ProcessScanner = {
  listAgentProcesses: () => laufend.map((s) => `${s.pid} claude`).join('\n'),
  // Die Verdrahtung ruft processCwd je erkannter PID auf; wir liefern das cwd
  // im lsof-Maschinenformat zurück.
  processCwd: (pid) => {
    const treffer = laufend.find((s) => s.pid === pid);
    return treffer ? `p${pid}\nfcwd\nn${treffer.projectPath}\n` : null;
  },
};

function makeCtx(over: Partial<AgentContext> = {}): AgentContext {
  return {
    root,
    nodePath: process.execPath,
    nodeZuAlt: null,
    hookScriptPath: HOOK_SCRIPT,
    scanner: fakeScanner,
    openPath: (dir) => geoeffnet.push(dir),
    ...over,
  };
}

/** Legt eine echte Audit-Session mit gegebenem Projekt-cwd an und liefert deren ref. */
function legeSessionAn(cwd: string, sessionId: string): string {
  const store = SessionStore.openSession({
    root,
    cwd,
    workspace: 'default',
    sessionId,
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-opus' },
  });
  return store.sessionId;
}

beforeEach(() => {
  _leereAggregatCache();
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-agent-root-'));
  projRunning = mkdtempSync(path.join(os.tmpdir(), 'auditwall-proj-run-'));
  projAudit = mkdtempSync(path.join(os.tmpdir(), 'auditwall-proj-audit-'));
  geoeffnet = [];
  laufend = [{ pid: 4321, projectPath: projRunning }];
});

afterEach(() => {
  for (const p of [root, projRunning, projAudit]) {
    rmSync(p, { recursive: true, force: true });
  }
});

describe('listRecordableProjects: Allowlist-Vereinigung', () => {
  it('vereinigt laufende Sessions und Audit-cwd, sortiert, mit korrekten Flags', () => {
    legeSessionAn(projAudit, 'sess-audit-0001');
    const projekte = listRecordableProjects(makeCtx());
    const pfade = projekte.map((p) => p.projectPath);

    expect(pfade).toContain(path.resolve(projRunning));
    expect(pfade).toContain(path.resolve(projAudit));
    // deterministisch sortiert
    expect([...pfade]).toEqual([...pfade].sort());

    const run = projekte.find((p) => p.projectPath === path.resolve(projRunning));
    const aud = projekte.find((p) => p.projectPath === path.resolve(projAudit));
    expect(run?.running).toBe(true);
    expect(aud?.running).toBe(false); // nur in Audit-Daten, nicht laufend
    expect(run?.projectName).toBe(path.basename(projRunning));
    expect(run?.recording).toBe(false); // noch kein Projekt-Hook installiert
  });
});

describe('listRunningAgentSessions: read-only', () => {
  it('liefert pid, aufgelösten Projektpfad, Name und Aufzeichnungs-Status', () => {
    const sessions = listRunningAgentSessions(makeCtx());
    expect(sessions).toEqual([
      {
        pid: 4321,
        projectPath: path.resolve(projRunning),
        projectName: path.basename(projRunning),
        recording: false,
      },
    ]);
  });
});

describe('setProjectRecording: Allowlist fail-closed', () => {
  it('lehnt einen NICHT-allowlisteten projectPath ab (kein Schreiben)', () => {
    const fremd = mkdtempSync(path.join(os.tmpdir(), 'auditwall-fremd-'));
    try {
      expect(() => setProjectRecording(makeCtx(), { projectPath: fremd, enabled: true })).toThrow(
        ProjectNotAllowedError,
      );
      // Fail-closed: KEINE settings.json im fremden Projekt.
      expect(existsSync(path.join(fremd, '.claude', 'settings.json'))).toBe(false);
    } finally {
      rmSync(fremd, { recursive: true, force: true });
    }
  });

  it('lehnt einen ~/..-Ausbruch ab (aufgelöster Pfad nicht in Allowlist)', () => {
    expect(() =>
      setProjectRecording(makeCtx(), {
        projectPath: path.join(projAudit, '..', '..', 'etc'),
        enabled: true,
      }),
    ).toThrow(ProjectNotAllowedError);
  });

  it('installiert für ein allowlistetes Projekt (Projekt-Scope, node-Kommando)', () => {
    legeSessionAn(projAudit, 'sess-audit-0002');

    const projekte = setProjectRecording(makeCtx(), { projectPath: projAudit, enabled: true });
    const settingsPath = path.join(projAudit, '.claude', 'settings.json');
    expect(existsSync(settingsPath)).toBe(true);

    const settings = JSON.parse(readFileSync(settingsPath, 'utf8')) as Record<string, unknown>;
    expect(hooksInstalled(settings)).toBe(true);

    const hooks = settings['hooks'] as Record<string, Array<{ hooks: Array<{ command: string }> }>>;
    const command = hooks['SessionStart']?.[0]?.hooks?.[0]?.command;
    // Das Kommando ist das im Main berechnete node-Kommando (kein Renderer-Wert).
    expect(command).toContain(HOOK_SCRIPT.split(path.sep).join('/'));
    expect(command).toContain(process.execPath.split(path.sep).join('/'));
    expect(command).not.toContain('--codex');

    // Die neue Projektliste meldet recording=true für dieses Projekt.
    expect(projekte.find((p) => p.projectPath === path.resolve(projAudit))?.recording).toBe(true);
  });

  it('deinstalliert rückstandsfrei (Merge/Backup) und ist idempotent', () => {
    legeSessionAn(projAudit, 'sess-audit-0003');
    const settingsPath = path.join(projAudit, '.claude', 'settings.json');

    setProjectRecording(makeCtx(), { projectPath: projAudit, enabled: true });
    const vorher = readFileSync(settingsPath, 'utf8');
    // idempotent: zweiter Install ändert nichts
    setProjectRecording(makeCtx(), { projectPath: projAudit, enabled: true });
    expect(readFileSync(settingsPath, 'utf8')).toBe(vorher);

    setProjectRecording(makeCtx(), { projectPath: projAudit, enabled: false });
    expect(hooksInstalled(JSON.parse(readFileSync(settingsPath, 'utf8')))).toBe(false);
    expect(readFileSync(settingsPath, 'utf8')).not.toContain('auditwall-hook');
    // Backup der vorherigen (installierten) Fassung wurde angelegt.
    const backups = readdirSync(path.join(projAudit, '.claude')).filter((n) =>
      n.startsWith('settings.json.auditwall-backup-'),
    );
    expect(backups.length).toBeGreaterThan(0);
  });

  it('erkennt einen Hook, der ins Leere zeigt, und trägt ihn beim Einschalten neu ein', () => {
    legeSessionAn(projAudit, 'sess-audit-0005');
    legeSessionAn(projRunning, 'sess-audit-0006');
    const alt = makeCtx({ hookScriptPath: path.join(root, 'Alt', 'auditwall-hook.mjs') });
    setProjectRecording(alt, { projectPath: projAudit, enabled: true });
    setProjectRecording(alt, { projectPath: projRunning, enabled: true });

    const zustand = (projekt: string): unknown =>
      listRecordableProjects(makeCtx()).find((p) => p.projectPath === path.resolve(projekt));
    expect(zustand(projAudit)).toMatchObject({ recording: false, broken: true });
    expect(listRunningAgentSessions(makeCtx())[0]?.recording).toBe(false);

    setProjectRecording(makeCtx(), { projectPath: projAudit, enabled: true });
    expect(zustand(projAudit)).toMatchObject({ recording: true, broken: false });
  });

  it('installiert fail-closed KEINEN Hook ohne node-Interpreter (nodePath=null)', () => {
    legeSessionAn(projAudit, 'sess-audit-0004');
    expect(() =>
      setProjectRecording(makeCtx({ nodePath: null }), { projectPath: projAudit, enabled: true }),
    ).toThrow();
    expect(existsSync(path.join(projAudit, '.claude', 'settings.json'))).toBe(false);
  });
});

describe('openSessionLogFolder: Containment', () => {
  it('öffnet den Log-Ordner einer gültigen Session (innerhalb der Wurzel)', () => {
    const ref = legeSessionAn(projAudit, 'sess-open-0001');
    _leereAggregatCache();
    const res = openSessionLogFolder(makeCtx(), { sessionRef: ref });
    expect(res).toEqual({ opened: true }); // nur ein bool, KEIN Pfad im Ergebnis
    expect(geoeffnet).toHaveLength(1);
    // Der geöffnete Pfad liegt INNERHALB der (real aufgelösten) Audit-Wurzel.
    const geoeffnetReal = geoeffnet[0] as string;
    const relativ = path.relative(realpathSync(root), geoeffnetReal);
    expect(relativ.startsWith('..')).toBe(false);
    expect(path.isAbsolute(relativ)).toBe(false);
  });

  it('verweigert eine Referenz mit ..-Ausbruch (Öffner nicht aufgerufen)', () => {
    const res = openSessionLogFolder(makeCtx(), { sessionRef: '../../etc' });
    expect(res).toEqual({ opened: false });
    expect(geoeffnet).toHaveLength(0);
  });

  it('verweigert einen absoluten Pfad außerhalb der Wurzel', () => {
    const res = openSessionLogFolder(makeCtx(), { sessionRef: '/etc' });
    expect(res).toEqual({ opened: false });
    expect(geoeffnet).toHaveLength(0);
  });

  it('liefert opened:false, wenn der Öffner scheitert (harmlos, kein Wurf)', () => {
    const ref = legeSessionAn(projAudit, 'sess-open-0002');
    _leereAggregatCache();
    const res = openSessionLogFolder(
      makeCtx({
        openPath: () => {
          throw new Error('openPath kaputt');
        },
      }),
      { sessionRef: ref },
    );
    expect(res).toEqual({ opened: false });
  });
});

describe('App-Einstellungen: contained', () => {
  it('Default ist Auto-Öffnen an; Setzen persistiert contained', () => {
    expect(getAppSettings(makeCtx()).autoOpenLogFolderOnFinalize).toBe(true);

    const aus = setAutoOpenLogFolder(makeCtx(), false);
    expect(aus.autoOpenLogFolderOnFinalize).toBe(false);
    expect(getAppSettings(makeCtx()).autoOpenLogFolderOnFinalize).toBe(false);
    // Datei liegt INNERHALB der Audit-Wurzel.
    expect(existsSync(path.join(root, '.auditwall', 'app-settings.json'))).toBe(true);

    const ein = setAutoOpenLogFolder(makeCtx(), true);
    expect(ein.autoOpenLogFolderOnFinalize).toBe(true);
  });
});
