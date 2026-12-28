import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  SCHEMA_VERSION,
  SessionStore,
  ensureKeyPair,
  loadPublicKey,
  newEventId,
  publicKeyFingerprint,
  type AuditEventInput,
} from '@auditwall/audit-store';
import { buildAuditPack, buildZip, readZipToMap } from '@auditwall/export-pack';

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

function makeSession(sessionId: string, workspace: string): void {
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-opus' },
    sessionId,
    cwd: '/tmp/projekt',
    workspace,
    root: t.root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  store.appendEvent(ev(store.sessionId, 'session.start'));
  store.appendEvent(ev(store.sessionId, 'session.end'));
  store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
}

/** Pusht zwei finalisierte Sessions in einen frischen Ordner und liefert ihn. */
async function seedSharedFolder(): Promise<string> {
  makeSession('sess-a', 'projekt-alpha');
  makeSession('sess-b', 'projekt-beta');
  const ziel = path.join(t.root, 'geteilt');
  await run(t, ['push', ziel, '--all']);
  t.stdoutLines.length = 0;
  return ziel;
}

describe('auditwall team', () => {
  it('aggregiert einen Ordner mit gültigen Packs (Tabelle + Summen)', async () => {
    const ziel = await seedSharedFolder();
    const code = await run(t, ['team', ziel]);
    expect(code).toBe(0);
    const out = stdoutText(t);
    expect(out).toMatch(/2 gültig/);
    expect(out).toMatch(/projekt-alpha/);
    expect(out).toMatch(/projekt-beta/);
    expect(out).toMatch(/Signer/);
    expect(out).toMatch(/unbekannt/); // ohne Trust-Datei
    expect(out).toMatch(/Ungültige Packs: keine/);
  });

  it('listet ein manipuliertes Pack als UNGÜLTIG und zählt es NICHT mit', async () => {
    const ziel = await seedSharedFolder();
    // Ein Pack manipulieren: ein Byte in events.jsonl kippen und neu packen.
    const name = readdirSync(ziel).find((n) => n.includes('sess-a')) as string;
    const pfad = path.join(ziel, name);
    const map = readZipToMap(readFileSync(pfad));
    const events = Buffer.from(map.get('events.jsonl') as Buffer);
    events[events.length - 5] = (events[events.length - 5] as number) ^ 0x01;
    map.set('events.jsonl', events);
    writeFileSync(pfad, buildZip([...map.entries()].map(([p, bytes]) => ({ path: p, bytes }))));

    const code = await run(t, ['team', ziel]);
    expect(code).toBe(0);
    const out = stdoutText(t);
    expect(out).toMatch(/1 gültig/);
    expect(out).toMatch(/1 ungültig/);
    expect(out).toMatch(/UNGÜLTIGE \/ nicht verankerte Packs/);
    expect(out).toMatch(/Hash-Kette/);
  });

  it('weist ein OFFENES (nicht versiegeltes) Pack im Ordner als offen aus', async () => {
    const ziel = await seedSharedFolder();
    // Eine OFFENE Session bauen (NICHT finalisieren) und ihr signiertes Pack
    // direkt in den geteilten Ordner legen. `push` würde das ablehnen, aber
    // `team` liest ALLE *.zip — der Vorbehalt MUSS also sichtbar sein.
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: '1.0.0', model: 'claude-opus' },
      sessionId: 'sess-offen',
      cwd: '/tmp/projekt',
      workspace: 'projekt-offen',
      root: t.root,
      startedAt: new Date('2026-07-05T12:00:00Z'),
      toolVersion: '0.1.0',
    });
    store.appendEvent(ev(store.sessionId, 'session.start'));
    const pack = buildAuditPack(store.sessionDir, { root: t.root });
    writeFileSync(path.join(ziel, 'projekt-offen__offen__sess-offen.zip'), pack.zipBytes);

    const code = await run(t, ['team', ziel]);
    expect(code).toBe(0);
    const out = stdoutText(t);
    // Das offene Pack wird zwar gezählt (3 gültig), aber ausdrücklich als offen ausgewiesen.
    expect(out).toMatch(/3 gültig/);
    expect(out).toMatch(/davon 1 OFFEN\/nicht versiegelt/);
    expect(out).toMatch(/OFFENE \(nicht versiegelte\) Sessions/);
    expect(out).toMatch(/Änderungen fallen NICHT sicher auf/);
    // namentlich in der Offen-Liste.
    expect(out).toMatch(/sess-offen/);
  });

  it('markiert Signer mit --trust als vertraut', async () => {
    const ziel = await seedSharedFolder();
    // Fingerprint dieses Rechners aus dem Schlüsselpaar bestimmen.
    const fp = publicKeyFingerprint(loadPublicKey(t.root));
    const trustPfad = path.join(t.root, 'trust.json');
    writeFileSync(trustPfad, JSON.stringify({ [fp]: 'Team Alpha' }));

    const code = await run(t, ['team', ziel, '--trust', trustPfad]);
    expect(code).toBe(0);
    expect(stdoutText(t)).toMatch(/vertraut \(Team Alpha\)/);
  });

  it('schreibt einen HTML-Report mit --out', async () => {
    const ziel = await seedSharedFolder();
    const out = path.join(t.root, 'team-report.html');
    const code = await run(t, ['team', ziel, '--out', out]);
    expect(code).toBe(0);
    expect(existsSync(out)).toBe(true);
    const html = readFileSync(out, 'utf8');
    expect(html).toContain('Team-Report');
    expect(html).toContain('Vertrauensanker');
    expect(html).toContain('Offene (nicht versiegelte) Sessions');
    expect(html).toContain('Davon offen (nicht versiegelt)');
    expect(stdoutText(t)).toMatch(/Team-Report \(HTML\) erstellt/);
  });

  it('schreibt einen PDF-Report mit --out', async () => {
    const ziel = await seedSharedFolder();
    const out = path.join(t.root, 'team-report.pdf');
    const code = await run(t, ['team', ziel, '--out', out]);
    expect(code).toBe(0);
    expect(existsSync(out)).toBe(true);
    expect(readFileSync(out).toString('latin1').startsWith('%PDF-')).toBe(true);
  });

  it('meldet einen leeren/zip-losen Ordner ehrlich (Exit 0)', async () => {
    const leer = mkdtempSync(path.join(os.tmpdir(), 'auditwall-leer-'));
    try {
      const code = await run(t, ['team', leer]);
      expect(code).toBe(0);
      expect(stdoutText(t)).toMatch(/Keine \*\.zip/);
    } finally {
      rmSync(leer, { recursive: true, force: true });
    }
  });

  it('meldet einen fehlenden Ordner als Bedienungsfehler (Exit 2)', async () => {
    const code = await run(t, ['team', path.join(t.root, 'gibtsnicht')]);
    expect(code).toBe(2);
    expect(stderrText(t)).toMatch(/nicht gefunden/);
  });

  it('lehnt eine unbekannte Report-Endung ab (Exit 2)', async () => {
    const ziel = await seedSharedFolder();
    const code = await run(t, ['team', ziel, '--out', path.join(t.root, 'report.txt')]);
    expect(code).toBe(2);
    expect(stderrText(t)).toMatch(/\.html oder \.pdf/);
  });
});
