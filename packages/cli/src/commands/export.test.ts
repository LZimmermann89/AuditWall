import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
import { AUDIT_PACK_FILENAME, buildZip, readZipToMap } from '@auditwall/export-pack';
import { encryptRaw, writeVaultBlob } from '@auditwall/redactor';

import { makeTestCtx, run, stdoutText, stderrText, type TestCtx } from '../testing/helpers.js';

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

function makeSession(opts: { finalize?: boolean; rawVault?: boolean } = {}): string {
  ensureKeyPair(t.root);
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    sessionId: 'sess-cli-1',
    cwd: '/tmp/projekt',
    workspace: 'firma-x',
    root: t.root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  store.appendEvent(ev(store.sessionId, 'session.start'));
  if (opts.rawVault === true) {
    writeVaultBlob(store.sessionDir, newEventId(), encryptRaw('geheim', 'passphrase123'));
  }
  if (opts.finalize !== false) {
    store.appendEvent(ev(store.sessionId, 'session.end'));
    store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  }
  return store.sessionDir;
}

describe('auditwall export', () => {
  it('erzeugt ein signiertes Pack und nennt den Fingerprint (Exit 0)', async () => {
    const sessionDir = makeSession();
    const code = await run(t, ['export', sessionDir]);
    expect(code).toBe(0);
    const ausgabe = stdoutText(t);
    expect(ausgabe).toMatch(/Audit-Pack erstellt/);
    expect(ausgabe).toMatch(/Schlüssel-Fingerprint: sha256(?::[0-9a-f]{2}){32}/);
    expect(ausgabe).toMatch(/keine Daten übertragen/);
    const packPfad = path.join(sessionDir, 'export', AUDIT_PACK_FILENAME);
    expect(existsSync(packPfad)).toBe(true);
  });

  it('schreibt das Pack an --out', async () => {
    const sessionDir = makeSession();
    const out = path.join(t.root, 'mein-pack.zip');
    const code = await run(t, ['export', sessionDir, '--out', out]);
    expect(code).toBe(0);
    expect(existsSync(out)).toBe(true);
    const map = readZipToMap(readFileSync(out));
    expect(map.has('manifest.sig')).toBe(true);
  });

  it('schließt den Rohdaten-Tresor beim Standard-Export aus', async () => {
    const sessionDir = makeSession({ rawVault: true });
    const out = path.join(t.root, 'std.zip');
    await run(t, ['export', sessionDir, '--out', out]);
    const map = readZipToMap(readFileSync(out));
    expect([...map.keys()].some((k) => k.startsWith('evidence/snapshots/raw-vault/'))).toBe(false);
    expect(stdoutText(t)).toMatch(/redigiert/);
  });

  it('verlangt --confirm-raw für den Rohdaten-Export (Exit 2)', async () => {
    const sessionDir = makeSession({ rawVault: true });
    const code = await run(t, ['export', sessionDir, '--raw']);
    expect(code).toBe(2);
    expect(stderrText(t)).toMatch(/Brute-Force|bestätigt/);
  });

  it('nimmt den Rohdaten-Tresor nur mit --raw --confirm-raw mit (mit Warnung)', async () => {
    const sessionDir = makeSession({ rawVault: true });
    const out = path.join(t.root, 'raw.zip');
    const code = await run(t, ['export', sessionDir, '--out', out, '--raw', '--confirm-raw']);
    expect(code).toBe(0);
    const map = readZipToMap(readFileSync(out));
    expect([...map.keys()].some((k) => k.startsWith('evidence/snapshots/raw-vault/'))).toBe(true);
    expect(stdoutText(t)).toMatch(/ROHDATEN-EXPORT|WARNUNG/);
  });

  it('hängt an eine OFFENE Session ein export.created-Event an', async () => {
    const sessionDir = makeSession({ finalize: false });
    const code = await run(t, ['export', sessionDir]);
    expect(code).toBe(0);
    expect(stdoutText(t)).toMatch(/export\.created-Event/);
    const events = readFileSync(path.join(sessionDir, 'events.jsonl'), 'utf8');
    expect(events).toMatch(/"event_type":"export\.created"/);
  });

  it('lässt eine finalisierte (versiegelte) Session unverändert', async () => {
    const sessionDir = makeSession();
    const vorher = readFileSync(path.join(sessionDir, 'events.jsonl'), 'utf8');
    await run(t, ['export', sessionDir]);
    const nachher = readFileSync(path.join(sessionDir, 'events.jsonl'), 'utf8');
    expect(nachher).toBe(vorher);
    expect(stdoutText(t)).toMatch(/versiegelt|Siegel/);
  });
});

describe('auditwall export: Zusatzberichte', () => {
  it('--report erzeugt Management-Report als HTML und PDF neben dem Pack', async () => {
    const sessionDir = makeSession();
    const out = path.join(t.root, 'pack.zip');
    const code = await run(t, ['export', sessionDir, '--out', out, '--report']);
    expect(code).toBe(0);
    const html = path.join(t.root, 'management-report.html');
    const pdf = path.join(t.root, 'management-report.pdf');
    expect(existsSync(html)).toBe(true);
    expect(existsSync(pdf)).toBe(true);
    expect(readFileSync(html, 'utf8')).toContain('Executive Summary');
    expect(readFileSync(pdf).toString('latin1').startsWith('%PDF-')).toBe(true);
    expect(stdoutText(t)).toMatch(/Management-Report erstellt/);
  });

  it('--siem erzeugt ECS-JSONL + Hash-Manifest + Feld-Mapping', async () => {
    const sessionDir = makeSession();
    const out = path.join(t.root, 'pack.zip');
    await run(t, ['export', sessionDir, '--out', out, '--siem']);
    expect(existsSync(path.join(t.root, 'forensik-ecs.jsonl'))).toBe(true);
    expect(existsSync(path.join(t.root, 'forensik-ecs.hash-manifest.json'))).toBe(true);
    expect(existsSync(path.join(t.root, 'forensik-ecs.FELD-MAPPING.md'))).toBe(true);
    const manifest = JSON.parse(
      readFileSync(path.join(t.root, 'forensik-ecs.hash-manifest.json'), 'utf8'),
    );
    expect(manifest.algorithm).toBe('sha256');
  });

  it('--dev-export legt einen dev-export/-Ordner mit Kern-Dateien an', async () => {
    const sessionDir = makeSession();
    const out = path.join(t.root, 'pack.zip');
    await run(t, ['export', sessionDir, '--out', out, '--dev-export']);
    expect(existsSync(path.join(t.root, 'dev-export', 'events.jsonl'))).toBe(true);
    expect(existsSync(path.join(t.root, 'dev-export', 'INDEX.md'))).toBe(true);
  });
});

describe('auditwall verify --pack', () => {
  it('verifiziert ein frisch exportiertes Pack (Exit 0, Fingerprint prominent)', async () => {
    const sessionDir = makeSession();
    const out = path.join(t.root, 'p.zip');
    await run(t, ['export', sessionDir, '--out', out]);
    t.stdoutLines.length = 0;

    const code = await run(t, ['verify', '--pack', out]);
    expect(code).toBe(0);
    const ausgabe = stdoutText(t);
    expect(ausgabe).toMatch(/Hash-Kette: gültig/);
    expect(ausgabe).toMatch(/Ed25519-Signatur: gültig/);
    expect(ausgabe).toMatch(/Schlüssel-Fingerprint: sha256/);
    expect(ausgabe).toMatch(/ZWEITEN Kanal/);
    expect(ausgabe).toMatch(/Ergebnis: GÜLTIG/);
  });

  it('erkennt ein manipuliertes Pack (1 Byte gekippt) (Exit 1)', async () => {
    const sessionDir = makeSession();
    const out = path.join(t.root, 'p.zip');
    await run(t, ['export', sessionDir, '--out', out]);
    // events.jsonl inhaltlich um 1 Byte verändern und Pack deterministisch neu
    // packen (gültige CRCs), damit wirklich der INHALT — nicht nur ein
    // kosmetisches ZIP-Metadatenfeld — manipuliert ist: die Kette muss brechen.
    const map = readZipToMap(readFileSync(out));
    const events = Buffer.from(map.get('events.jsonl') as Buffer);
    events[events.length - 5] = (events[events.length - 5] as number) ^ 0x01;
    map.set('events.jsonl', events);
    writeFileSync(out, buildZip([...map.entries()].map(([p, bytes]) => ({ path: p, bytes }))));
    t.stdoutLines.length = 0;

    const code = await run(t, ['verify', '--pack', out]);
    expect(code).toBe(1);
    expect(stdoutText(t)).toMatch(/UNGÜLTIG/);
    expect(stdoutText(t)).toMatch(/Hash-Kette: UNGÜLTIG/);
  });

  it('prüft AUTARK auf fremdem Rechner: nur Pack + public-key.pem, kein HOME', async () => {
    const sessionDir = makeSession();
    const out = path.join(t.root, 'p.zip');
    await run(t, ['export', sessionDir, '--out', out]);

    // Pack + Public Key in ein frisches Verzeichnis kopieren; Original-HOME löschen.
    const fremd = mkdtempSync(path.join(os.tmpdir(), 'auditwall-fremd-'));
    try {
      const packKopie = path.join(fremd, 'pack.zip');
      const keyKopie = path.join(fremd, 'public-key.pem');
      writeFileSync(packKopie, readFileSync(out));
      writeFileSync(keyKopie, readFileSync(path.join(t.root, '.auditwall', 'public-key.pem')));

      const fremdCtx = makeTestCtx();
      // AUDITWALL_HOME zeigt auf ein leeres, schlüsselloses Verzeichnis.
      try {
        const code = await run(fremdCtx, ['verify', '--pack', packKopie, '--key', keyKopie]);
        expect(code).toBe(0);
        expect(stdoutText(fremdCtx)).toMatch(/übergebener Schlüssel|Ergebnis: GÜLTIG/);
      } finally {
        fremdCtx.cleanup();
      }
    } finally {
      rmSync(fremd, { recursive: true, force: true });
    }
  });

  it('meldet einen fehlenden Pack-Pfad als Bedienungsfehler (Exit 2)', async () => {
    const code = await run(t, ['verify', '--pack', path.join(t.root, 'gibtsnicht.zip')]);
    expect(code).toBe(2);
    expect(stderrText(t)).toMatch(/nicht gefunden/);
  });
});
