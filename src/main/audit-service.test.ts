/**
 * Regressionstests zur Pfad-Containment-Härtung der Manifest-Datei-Hash-Prüfung
 * (fail-closed). Der Datei-Leser darf AUSSCHLIESSLICH reguläre
 * Dateien innerhalb des Session-Ordners lesen — ein manipuliertes Manifest darf
 * kein Datei-Existenz-/Hash-Orakel für das übrige Dateisystem erzeugen und keine
 * Symlinks folgen oder aus der Audit-Wurzel ausbrechen. Läuft ohne Electron.
 */

import {
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { SESSION_FILES } from '@auditwall/audit-store';

import {
  _leereAggregatCache,
  getDiffIndex,
  getSessionDetail,
  getSessionEvents,
  groesseManifestDateiContained,
  leseManifestDateiContained,
  listSessionItems,
  verifySessionResult,
} from './audit-service.js';
import { baueEventInput, baueSession } from './testing.js';
import { SessionStore, newEventId } from '@auditwall/audit-store';

let root: string;
let ausserhalb: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-svc-'));
  ausserhalb = mkdtempSync(path.join(os.tmpdir(), 'auditwall-extern-'));
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  rmSync(ausserhalb, { recursive: true, force: true });
});

describe('leseManifestDateiContained (fail-closed)', () => {
  it('liest eine reguläre Datei innerhalb des Session-Ordners', () => {
    const sessionDir = realpathSync(baueSession(root, { sessionId: 's1', finalisieren: true }));
    const bytes = leseManifestDateiContained(sessionDir, SESSION_FILES.events);
    expect(bytes).not.toBeNull();
    expect(bytes).toEqual(readFileSync(path.join(sessionDir, SESSION_FILES.events)));
  });

  it('liest einen legitimen evidence-Unterpfad (POSIX-Separator erlaubt)', () => {
    const sessionDir = realpathSync(baueSession(root, { sessionId: 's-ev', finalisieren: true }));
    writeFileSync(path.join(sessionDir, 'evidence', 'diffs', 'x.diff'), 'inhalt');
    const bytes = leseManifestDateiContained(sessionDir, 'evidence/diffs/x.diff');
    expect(bytes?.toString()).toBe('inhalt');
  });

  it('verweigert ..-Traversal aus der Audit-Wurzel', () => {
    const sessionDir = realpathSync(baueSession(root, { sessionId: 's2', finalisieren: true }));
    const geheim = path.join(ausserhalb, 'geheim.txt');
    writeFileSync(geheim, 'streng geheim');
    const relativ = path.relative(sessionDir, geheim); // enthält '..'
    expect(leseManifestDateiContained(sessionDir, relativ)).toBeNull();
    expect(leseManifestDateiContained(sessionDir, '../../../../../../etc/passwd')).toBeNull();
  });

  it('verweigert absolute Pfade', () => {
    const sessionDir = realpathSync(baueSession(root, { sessionId: 's3', finalisieren: true }));
    expect(leseManifestDateiContained(sessionDir, '/etc/passwd')).toBeNull();
  });

  it('verweigert Backslash-Separatoren und Null-Bytes', () => {
    const sessionDir = realpathSync(baueSession(root, { sessionId: 's4', finalisieren: true }));
    expect(leseManifestDateiContained(sessionDir, 'evidence\\..\\..\\escape')).toBeNull();
    expect(leseManifestDateiContained(sessionDir, 'events.jsonl\0')).toBeNull();
  });

  it('verweigert . und .. als Segmente', () => {
    const sessionDir = realpathSync(baueSession(root, { sessionId: 's5', finalisieren: true }));
    expect(leseManifestDateiContained(sessionDir, 'evidence/../events.jsonl')).toBeNull();
    expect(leseManifestDateiContained(sessionDir, './events.jsonl')).toBeNull();
    expect(leseManifestDateiContained(sessionDir, '..')).toBeNull();
  });

  it('folgt keinem Symlink, der aus dem Session-Ordner hinausweist', () => {
    const sessionDir = realpathSync(baueSession(root, { sessionId: 's6', finalisieren: true }));
    const geheim = path.join(ausserhalb, 'geheim.txt');
    writeFileSync(geheim, 'streng geheim');
    // Ein als normaler files-Schlüssel getarnter Symlink INNERHALB des Ordners,
    // der nach außen zeigt, wird nicht gefolgt (realpath ≠ lexikalisches Ziel).
    const link = path.join(sessionDir, 'evidence', 'diffs', 'link.diff');
    symlinkSync(geheim, link);
    expect(leseManifestDateiContained(sessionDir, 'evidence/diffs/link.diff')).toBeNull();
  });

  it('liefert null für nicht existierende Dateien', () => {
    const sessionDir = realpathSync(baueSession(root, { sessionId: 's7', finalisieren: true }));
    expect(leseManifestDateiContained(sessionDir, 'gibt-es-nicht.txt')).toBeNull();
  });
});

describe('verifySessionResult (Manipulation → fail-closed)', () => {
  it('erzeugt kein Datei-Orakel bei manipuliertem manifest.files-Schlüssel', () => {
    const sessionDir = baueSession(root, { sessionId: 'evil', finalisieren: true });
    const manifestPfad = path.join(sessionDir, SESSION_FILES.manifest);
    const manifest = JSON.parse(readFileSync(manifestPfad, 'utf8')) as {
      files: Record<string, string>;
    };
    // Traversal-Schlüssel auf eine reale Datei außerhalb der Wurzel einschleusen.
    const geheim = path.join(ausserhalb, 'geheim.txt');
    writeFileSync(geheim, 'streng geheim');
    const relativ = path.relative(sessionDir, geheim);
    manifest.files[relativ] = 'sha256:deadbeef';
    writeFileSync(manifestPfad, JSON.stringify(manifest));

    // Referenz über den Ordnernamen (wie im realen Angriff), da das manipulierte
    // Manifest nicht mehr schema-valide ist und die Session-ID nicht mehr geparst
    // werden kann.
    const ergebnis = verifySessionResult(root, path.basename(sessionDir));
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.manifestValid).toBe(false);
    // KEIN Leak/Orakel: der externe Pfad taucht in keiner Abweichungsmeldung auf.
    for (const meldung of ergebnis.manifestMismatches) {
      expect(meldung.includes('geheim')).toBe(false);
      expect(meldung.includes('..')).toBe(false);
    }
  });
});

describe('Aggregations-Cache (kein Voll-Reparse, aber keine veralteten Daten)', () => {
  beforeEach(() => _leereAggregatCache());

  it('spiegelt neue Ereignisse trotz Cache wider (Invalidierung über size/mtime)', () => {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId: 'wachs',
      cwd: '/tmp/projekt',
      root,
      workspace: 'w',
      startedAt: new Date('2026-07-05T14:32:10Z'),
    });
    store.appendEvent(
      baueEventInput({
        event_type: 'session.start',
        session: { session_id: 'wachs', cwd: '/tmp/projekt' },
        time: { observed_at: '2026-07-05T14:32:10Z' },
      }),
    );

    const erste = listSessionItems(root, 'w');
    expect(erste).toHaveLength(1);
    expect(erste[0]!.eventCount).toBe(1);
    expect(erste[0]!.chainValid).toBe(true);

    // Weiteres Ereignis → events.jsonl/hash-chain.jsonl wachsen: die geänderte
    // Datei-Kennung MUSS den Cache invalidieren (kein veralteter eventCount).
    store.appendEvent(
      baueEventInput({
        event_id: newEventId(),
        event_type: 'tool.post',
        session: { session_id: 'wachs', cwd: '/tmp/projekt' },
        time: { observed_at: '2026-07-05T14:32:12Z' },
      }),
    );

    const zweite = listSessionItems(root, 'w');
    expect(zweite[0]!.eventCount).toBe(2);
    expect(zweite[0]!.chainValid).toBe(true);
  });

  it('liefert für eine unveränderte (finalisierte) Session stabile Werte', () => {
    baueSession(root, { sessionId: 'stabil', workspace: 'w', anzahl: 2, finalisieren: true });
    const a = listSessionItems(root, 'w');
    const b = listSessionItems(root, 'w'); // zweiter Aufruf: Cache-Treffer
    expect(b).toEqual(a);
    expect(a[0]!.chainValid).toBe(true);
  });
});

describe('mehrere Akten zu einer Sitzung', () => {
  it('sind einzeln ansprechbar und als Fortsetzung erkennbar', () => {
    const erste = baueSession(root, { sessionId: 'lang', workspace: 'w', finalisieren: true });
    const folder = path.basename(erste);
    baueSession(root, {
      sessionId: 'lang',
      workspace: 'w',
      anzahl: 2,
      start: { continues: { folder, event_hash: `sha256:${'a'.repeat(64)}` } },
    });

    const liste = listSessionItems(root, null);
    expect(liste.map((s) => s.sessionId)).toEqual(['lang', 'lang']);
    expect(new Set(liste.map((s) => s.ref)).size).toBe(2);
    expect(liste.map((s) => s.setztFort)).toEqual([null, folder]);
    expect(listSessionItems(root, null)).toEqual(liste); // zweiter Aufruf aus dem Zwischenspeicher
    for (const s of liste) {
      expect(s.ref).not.toContain(root);
      expect(getSessionEvents(root, s.ref)).toHaveLength(s.eventCount);
      expect(getSessionDetail(root, s.ref)).toMatchObject({
        ref: s.ref,
        folderName: s.folderName,
        finalized: s.finalized,
      });
    }
  });
});

describe('getDiffIndex / groesseManifestDateiContained (Größe ohne Voll-Read)', () => {
  it('ermittelt Diff-Größen contained per stat', () => {
    const sessionDir = realpathSync(baueSession(root, { sessionId: 'd1', finalisieren: true }));
    writeFileSync(path.join(sessionDir, 'evidence', 'diffs', 'a.diff'), 'hallo'); // 5 Bytes
    const idx = getDiffIndex(root, path.basename(sessionDir));
    expect(idx.diffs.find((d) => d.id === 'a.diff')?.sizeBytes).toBe(5);
  });

  it('verweigert Symlinks/Traversal/absolute Pfade (gleiche fail-closed-Regeln wie der Voll-Read)', () => {
    const sessionDir = realpathSync(baueSession(root, { sessionId: 'd2', finalisieren: true }));
    expect(groesseManifestDateiContained(sessionDir, '/etc/passwd')).toBeNull();
    expect(groesseManifestDateiContained(sessionDir, '../escape')).toBeNull();
    const geheim = path.join(ausserhalb, 'geheim.txt');
    writeFileSync(geheim, 'streng geheim');
    const link = path.join(sessionDir, 'evidence', 'diffs', 'link.diff');
    symlinkSync(geheim, link);
    expect(groesseManifestDateiContained(sessionDir, 'evidence/diffs/link.diff')).toBeNull();
  });
});

describe('getSessionEvents: geänderte Dateien', () => {
  it('reicht Dateien, Anzahl und Vergleichsstand weiter, ältere Belege ohne Angabe', () => {
    const dir = baueSession(root, { sessionId: 'abc123', anzahl: 1 });
    const store = SessionStore.resumeSession(dir);
    const git = {
      repo_root: '/p',
      branch: 'main',
      head_before: 'a',
      head_after: 'a',
      diff_ref: 'evidence/diffs/evt_X.diff',
    };
    const neu = baueEventInput({
      event_type: 'tool.post',
      git: {
        ...git,
        compared_to: 'before-action',
        files: [
          { path: 'a.ts', change: 'created' },
          { path: 'b.ts', change: 'modified', changed_before: true },
        ],
        files_total: 7,
      },
    });
    const minimal = baueEventInput({
      event_type: 'tool.post',
      git: { ...git, diff_ref: '', compared_to: 'last-commit', files_total: 2 },
    });
    const alt = baueEventInput({ event_type: 'tool.post', git });
    for (const event of [neu, minimal, alt]) store.appendEvent(event);

    const nachId = new Map(getSessionEvents(root, 'abc123').map((e) => [e.eventId, e]));
    expect(nachId.get(neu.event_id)?.fileChanges).toEqual({
      seitVorDerAktion: true,
      files: [
        { path: 'a.ts', change: 'created', changedBefore: false },
        { path: 'b.ts', change: 'modified', changedBefore: true },
      ],
      total: 7,
    });
    expect(nachId.get(minimal.event_id)?.fileChanges).toEqual({
      seitVorDerAktion: false,
      files: [],
      total: 2,
    });
    expect(nachId.get(alt.event_id)?.fileChanges).toBeNull();
    expect(nachId.get(alt.event_id)?.diffRef).toBe('evt_X.diff');
  });
});

describe('getSessionEvents: belegter Ausgang', () => {
  it('liest die Aktion älterer Akten aus policy-decisions.jsonl', () => {
    const dir = baueSession(root, { sessionId: 'abc123', anzahl: 1 });
    const store = SessionStore.resumeSession(dir);
    const geplant = baueEventInput({ event_type: 'tool.pre' });
    const regel = baueEventInput({ event_type: 'policy.decision', time: geplant.time });
    delete regel.tool;
    store.appendEvent(geplant);
    store.appendEvent(regel);
    writeFileSync(
      path.join(dir, SESSION_FILES.policyDecisions),
      `${JSON.stringify({ event_id: geplant.event_id, aktion: 'block' })}\n`,
    );
    const items = getSessionEvents(root, 'abc123');
    expect(items.find((e) => e.eventId === geplant.event_id)?.actionPrevented).toBe(true);
  });

  it('kennzeichnet alle Ereignisse einer gesperrten Aktion und sonst keine', () => {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: '1', model: 'm' },
      sessionId: 'abc123',
      cwd: '/tmp/projekt',
      root,
      workspace: 'w',
    });
    const befehl = (command: string): NonNullable<ReturnType<typeof baueEventInput>['tool']> => ({
      name: 'Bash',
      input_redacted: { command },
      response_redacted: {},
    });
    const start = baueEventInput({ event_type: 'session.start' });
    delete start.tool;
    const gesperrt = baueEventInput({ event_type: 'tool.pre', tool: befehl('mkfs x') });
    const regel = baueEventInput({
      event_type: 'policy.decision',
      policy: { action: 'block', enforced: true, event_ref: gesperrt.event_id },
    });
    delete regel.tool;
    store.appendEvent(start);
    store.appendEvent(gesperrt);
    store.appendEvent(regel);
    store.appendEvent(baueEventInput({ event_type: 'approval.blocked', tool: befehl('git push') }));

    const items = getSessionEvents(root, 'abc123');
    expect(items.map((e) => [e.eventType, e.actionPrevented, e.actionOutcome])).toEqual([
      ['session.start', false, null],
      ['tool.pre', true, 'von AuditWall gesperrt, nicht ausgeführt'],
      ['policy.decision', true, 'von AuditWall gesperrt, nicht ausgeführt'],
      // Ältere Akten führen die Bitte um Freigabe als `approval.blocked`.
      ['approval.requested', false, 'Freigabe angefragt, kein Ergebnis aufgezeichnet'],
    ]);
  });
});
