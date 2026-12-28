/**
 * Integrationstests der Stufe-2-Kanäle über die IPC-Vertrauensgrenze (ohne
 * Electron-Fenster): Diff-Lesen (contained + Traversal fail-closed),
 * Policy-Speichern (contained + Audit-Ereignis + fail-closed bei ungültig),
 * Export (Bestätigungspflicht für Rohdaten, richtige Funktion, relativer
 * Ablageort) und die Readiness-Pflicht-Fußzeile. Zusätzlich das reine
 * Selbsttest-Mapping und die erweiterten Event-Detail-Felder.
 */

import { existsSync, mkdirSync, readFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { policyConfigPath } from '@auditwall/policy-engine';
import { READINESS_FOOTER } from '@auditwall/export-pack';

import { IPC } from '../shared/channels.js';
import type {
  DiffContent,
  DiffIndex,
  EventItem,
  ExportResult,
  PolicySaveResult,
  ReadinessView,
} from '../shared/types.js';
import { toSelftestRunResult } from './audit-service.js';
import { handleIpc, type DispatchDeps } from './dispatch.js';
import { policyAuditPath } from './policy-audit.js';
import { baueSession } from './testing.js';

let root: string;
let deps: DispatchDeps;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-s2-'));
  deps = {
    root,
    beleg: {
      productVersion: '0.1.0-test',
      installationsPfad: '/app',
      home: root,
      cwd: root,
      buildHash: null,
    },
    now: () => '2026-07-06T00:00:00.000Z',
  };
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('Diff-Kanäle (contained, escaped)', () => {
  it('listet Diffs und liest einen contained Diff', () => {
    const sessionDir = baueSession(root, { sessionId: 's-diff' });
    const diffDir = path.join(sessionDir, 'evidence', 'diffs');
    mkdirSync(diffDir, { recursive: true });
    writeFileSync(path.join(diffDir, 'abc.diff'), '+<script>evil</script>\n-alt\n');

    const index = handleIpc(IPC.getDiffIndex, { ref: 's-diff' }, deps);
    expect(index.ok).toBe(true);
    if (index.ok) {
      expect((index.data as DiffIndex).diffs.map((d) => d.id)).toContain('abc.diff');
    }

    const inhalt = handleIpc(IPC.getDiff, { ref: 's-diff', diffId: 'abc.diff' }, deps);
    expect(inhalt.ok).toBe(true);
    if (inhalt.ok) {
      // Der Rohtext wird unverändert (unescaped) geliefert — der Renderer escaped ihn.
      expect((inhalt.data as DiffContent).text).toContain('<script>evil</script>');
    }
  });

  it('lehnt einen Traversal-diffId schon an der Vertrauensgrenze ab (Zod)', () => {
    baueSession(root, { sessionId: 's-diff2' });
    const res = handleIpc(IPC.getDiff, { ref: 's-diff2', diffId: '../../etc/passwd' }, deps);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('validation');
    }
  });

  it('meldet einen nicht existierenden Diff als not_found (fail-closed)', () => {
    baueSession(root, { sessionId: 's-diff3' });
    const res = handleIpc(IPC.getDiff, { ref: 's-diff3', diffId: 'gibtsnicht.diff' }, deps);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('not_found');
    }
  });
});

describe('Policy-Speichern (contained + Audit-Ereignis + fail-closed)', () => {
  it('schreibt policy.json contained und hängt ein Audit-Ereignis an', () => {
    const res = handleIpc(
      IPC.savePolicy,
      { config: { rules: [{ id: 'ask-git-push', enabled: false }] } },
      deps,
    );
    expect(res.ok).toBe(true);
    if (res.ok) {
      const save = res.data as PolicySaveResult;
      expect(save.aenderungen.length).toBeGreaterThan(0);
      expect(save.auditEreignis.entryHash.startsWith('sha256:')).toBe(true);
      const regel = save.policy.rules.find((r) => r.id === 'ask-git-push');
      expect(regel?.enabled).toBe(false);
    }
    // policy.json und das Audit-Protokoll liegen contained im Konfig-Ordner.
    expect(existsSync(policyConfigPath(root))).toBe(true);
    expect(existsSync(policyAuditPath(root))).toBe(true);
    const eintraege = readFileSync(policyAuditPath(root), 'utf8').trim().split('\n');
    expect(eintraege).toHaveLength(1);
  });

  it('lehnt eine ungültige Policy fail-closed ab und schreibt nichts (Zod)', () => {
    const res = handleIpc(
      IPC.savePolicy,
      { config: { rules: [{ id: 'x', aktion: 'unsinn' }] } },
      deps,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('validation');
    }
    expect(existsSync(policyConfigPath(root))).toBe(false);
  });
});

describe('Export (Bestätigung, richtige Funktion, relativer Ablageort)', () => {
  it('verlangt für den Rohdaten-Export eine ausdrückliche Bestätigung', () => {
    baueSession(root, { sessionId: 's-exp', finalisieren: true });
    const res = handleIpc(
      IPC.runExport,
      { kind: 'audit-pack', ref: 's-exp', includeRaw: true, confirmRaw: false },
      deps,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('confirmation');
    }
  });

  it('erzeugt einen Management-Report und liefert einen relativen Ablageort', () => {
    baueSession(root, { sessionId: 's-exp2', finalisieren: true });
    const res = handleIpc(IPC.runExport, { kind: 'management-report', ref: 's-exp2' }, deps);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const out = res.data as ExportResult;
      expect(out.kind).toBe('management-report');
      // Relativer, redigierter Pfad — kein absoluter Pfad-Leak.
      expect(out.location.startsWith('/')).toBe(false);
      expect(out.location).not.toContain(root);
      expect(existsSync(path.join(root, out.location))).toBe(true);
    }
  });

  it('erzeugt einen Readiness-Export mit Pflicht-Fußzeile', () => {
    baueSession(root, { sessionId: 's-exp3', finalisieren: true });
    const res = handleIpc(IPC.runExport, { kind: 'readiness', workspace: null }, deps);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const out = res.data as ExportResult;
      const md = readFileSync(path.join(root, out.location), 'utf8');
      expect(md).toContain(READINESS_FOOTER);
    }
  });
});

describe('Readiness-Ansicht & Selbsttest-Mapping', () => {
  it('getReadiness enthält die wortgetreue Pflicht-Fußzeile', () => {
    baueSession(root, { sessionId: 's-r', finalisieren: true });
    const res = handleIpc(IPC.getReadiness, { workspace: null }, deps);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect((res.data as ReadinessView).markdown).toContain(READINESS_FOOTER);
    }
  });

  it('toSelftestRunResult mappt ein Ergebnis deterministisch', () => {
    const view = toSelftestRunResult({
      outcome: 'unvollstaendig',
      ranAt: '2026-07-06T00:00:00.000Z',
      checks: [{ id: 'statischer-scan', titel: 'Scan', status: 'bestanden', details: ['ok'] }],
    });
    expect(view.outcome).toBe('unvollstaendig');
    expect(view.checks[0]?.status).toBe('bestanden');
    expect(view.checks[0]?.details).toEqual(['ok']);
  });
});

describe('Event-Detail-Felder', () => {
  it('liefert Hash-Status und redigierte Tool-Eingabe', () => {
    baueSession(root, { sessionId: 's-ev' });
    const res = handleIpc(IPC.getEvents, { ref: 's-ev' }, deps);
    expect(res.ok).toBe(true);
    if (res.ok) {
      const events = res.data as EventItem[];
      const toolEvent = events.find((e) => e.toolName === 'Bash');
      expect(toolEvent?.eventHash?.startsWith('sha256:')).toBe(true);
      expect(toolEvent?.toolInput).toContain('npm test');
    }
  });
});
