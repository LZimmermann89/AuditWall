import { generateKeyPairSync } from 'node:crypto';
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

import { buildAuditPack } from './audit-pack.js';
import { buildZip } from './zip-writer.js';
import { readZipToMap } from './zip-reader.js';
import { verifyAuditPack } from './verify-pack.js';

let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-pack-'));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function baseEvent(sessionId: string, typ: AuditEventInput['event_type']): AuditEventInput {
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

interface SessionOptions {
  withRawVault?: boolean;
  finalize?: boolean;
}

/** Legt eine (optional finalisierte) Test-Session mit Belegen an. */
function createSession(options: SessionOptions = {}): string {
  ensureKeyPair(root);
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    sessionId: 'sess-pack-1',
    cwd: '/tmp/projekt',
    workspace: 'firma-x',
    root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  const sid = store.sessionId;

  store.appendEvent(baseEvent(sid, 'session.start'));

  // tool.post mit Diff-Beleg unter evidence/diffs/.
  const toolEventId = newEventId();
  const diffPfad = path.join(store.sessionDir, 'evidence', 'diffs', `${toolEventId}.diff`);
  writeFileSync(diffPfad, '--- a/x\n+++ b/x\n@@ -1 +1 @@\n-alt\n+neu\n', 'utf8');
  store.appendEvent({
    ...baseEvent(sid, 'tool.post'),
    event_id: toolEventId,
    tool: {
      name: 'Edit',
      input_redacted: { file_path: '/tmp/projekt/x' },
      response_redacted: { ok: true },
    },
    git: {
      repo_root: '/tmp/projekt',
      branch: 'main',
      head_before: 'a'.repeat(40),
      head_after: 'b'.repeat(40),
      diff_ref: `evidence/diffs/${toolEventId}.diff`,
    },
  });

  if (options.withRawVault === true) {
    const vaultEventId = newEventId();
    writeVaultBlob(store.sessionDir, vaultEventId, encryptRaw('sehr geheim', 'passphrase123'));
  }

  if (options.finalize !== false) {
    store.appendEvent(baseEvent(sid, 'session.end'));
    store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  }
  return store.sessionDir;
}

/** Baut ein Pack neu, nachdem eine Datei im Archiv byteweise verändert wurde. */
function repackMitAenderung(zip: Buffer, ziel: string, transform: (b: Buffer) => Buffer): Buffer {
  const map = readZipToMap(zip);
  const original = map.get(ziel);
  if (original === undefined) throw new Error(`Testfehler: ${ziel} nicht im Pack`);
  map.set(ziel, transform(original));
  return buildZip([...map.entries()].map(([p, bytes]) => ({ path: p, bytes })));
}

describe('buildAuditPack: laufende Sitzung', () => {
  it('nimmt die vollständige Timeline mit, obwohl auf der Platte nur ein Hinweis steht', () => {
    const sessionDir = createSession({ finalize: false });
    const aufPlatte = readFileSync(path.join(sessionDir, 'session.md'), 'utf8');
    expect(aufPlatte).not.toContain('## Timeline');
    const imPack = readZipToMap(buildAuditPack(sessionDir, { root }).zipBytes).get('session.md');
    expect(imPack?.toString('utf8')).toContain('Tool ausgeführt: Edit');
    expect(imPack?.toString('utf8')).toContain('> Zwischenstand:');
    expect(readFileSync(path.join(sessionDir, 'session.md'), 'utf8')).toBe(aufPlatte);
  });

  it('übernimmt sie bei einer abgeschlossenen Sitzung unverändert von der Platte', () => {
    const sessionDir = createSession();
    const pack = readZipToMap(buildAuditPack(sessionDir, { root }).zipBytes);
    expect(pack.get('session.md')).toEqual(readFileSync(path.join(sessionDir, 'session.md')));
  });
});

describe('buildAuditPack: Struktur', () => {
  it('enthält alle Pflichtdateien inkl. Signatur, README und Public Key', () => {
    const sessionDir = createSession();
    const pack = buildAuditPack(sessionDir, { root });
    const map = readZipToMap(pack.zipBytes);
    for (const datei of [
      'manifest.json',
      'manifest.sig',
      'session.md',
      'events.jsonl',
      'hash-chain.jsonl',
      'redactions.jsonl',
      'policy-decisions.jsonl',
      'README_AUDIT_PACK.md',
      'public-key.pem',
    ]) {
      expect(map.has(datei), datei).toBe(true);
    }
    // Diff-Beleg ist enthalten.
    expect([...map.keys()].some((k) => k.startsWith('evidence/diffs/'))).toBe(true);
    // README nennt den Fingerprint.
    expect(map.get('README_AUDIT_PACK.md')?.toString('utf8')).toContain(pack.fingerprint);
  });

  it('schließt den Rohdaten-Tresor beim Standard-Export HART aus', () => {
    const sessionDir = createSession({ withRawVault: true });
    const pack = buildAuditPack(sessionDir, { root });
    const map = readZipToMap(pack.zipBytes);
    expect([...map.keys()].some((k) => k.startsWith('evidence/snapshots/raw-vault/'))).toBe(false);
    expect(pack.rawVaultIncluded).toBe(false);
  });

  it('nimmt den Rohdaten-Tresor NUR beim bestätigten Rohdaten-Export mit', () => {
    const sessionDir = createSession({ withRawVault: true });
    const pack = buildAuditPack(sessionDir, { root, includeRaw: true });
    const map = readZipToMap(pack.zipBytes);
    expect([...map.keys()].some((k) => k.startsWith('evidence/snapshots/raw-vault/'))).toBe(true);
    expect(pack.rawVaultIncluded).toBe(true);
  });

  it('ist deterministisch: zweimal bauen → byte-identische Packs', () => {
    const sessionDir = createSession();
    const a = buildAuditPack(sessionDir, { root });
    const b = buildAuditPack(sessionDir, { root });
    expect(Buffer.compare(a.zipBytes, b.zipBytes)).toBe(0);
  });

  it('wirft einen klaren Fehler, wenn der private Schlüssel fehlt', () => {
    const sessionDir = createSession();
    // Privaten Schlüssel entfernen.
    rmSync(path.join(root, '.auditwall', 'private-key.pem'), { force: true });
    expect(() => buildAuditPack(sessionDir, { root })).toThrow(/private.*Schlüssel fehlt/i);
  });
});

describe('verifyAuditPack: gültige Packs', () => {
  it('verifiziert ein frisch gebautes Pack (Kette + Datei-Hashes + Signatur)', () => {
    const sessionDir = createSession();
    const pack = buildAuditPack(sessionDir, { root });
    const ergebnis = verifyAuditPack(pack.zipBytes);
    expect(ergebnis.valid).toBe(true);
    expect(ergebnis.chain.valid).toBe(true);
    expect(ergebnis.signature.valid).toBe(true);
    expect(ergebnis.signature.keySource).toBe('pack');
    expect(ergebnis.fingerprint).toBe(pack.fingerprint);
  });

  it('verifiziert AUTARK ohne Schlüssel/HOME, nur mit dem Pack (public-key.pem)', () => {
    const sessionDir = createSession();
    const pack = buildAuditPack(sessionDir, { root });
    // Simuliert einen fremden Rechner: der Audit-Root wird komplett gelöscht,
    // es bleibt NUR das Pack. verifyAuditPack braucht keinerlei lokale Schlüssel.
    const zip = Buffer.from(pack.zipBytes);
    rmSync(root, { recursive: true, force: true });
    const ergebnis = verifyAuditPack(zip);
    expect(ergebnis.valid).toBe(true);
    expect(ergebnis.signature.keySource).toBe('pack');
  });

  it('akzeptiert einen extern übergebenen, passenden Public Key (--key)', () => {
    const sessionDir = createSession();
    const pack = buildAuditPack(sessionDir, { root });
    const pubPem = readFileSync(path.join(root, '.auditwall', 'public-key.pem'), 'utf8');
    const ergebnis = verifyAuditPack(pack.zipBytes, { publicKeyPem: pubPem });
    expect(ergebnis.valid).toBe(true);
    expect(ergebnis.signature.keySource).toBe('extern');
  });

  it('verifiziert auch eine OFFENE (nicht finalisierte) Session', () => {
    const sessionDir = createSession({ finalize: false });
    const pack = buildAuditPack(sessionDir, { root });
    const ergebnis = verifyAuditPack(pack.zipBytes);
    expect(ergebnis.valid).toBe(true);
    expect(ergebnis.chain.valid).toBe(true);
  });
});

describe('verifyAuditPack: Manipulationserkennung', () => {
  it('erkennt eine 1-Byte-Änderung in events.jsonl (Kette bricht)', () => {
    const sessionDir = createSession();
    const pack = buildAuditPack(sessionDir, { root });
    const manipuliert = repackMitAenderung(pack.zipBytes, 'events.jsonl', (b) => {
      const kopie = Buffer.from(b);
      kopie[10] = (kopie[10] as number) ^ 0x01;
      return kopie;
    });
    const ergebnis = verifyAuditPack(manipuliert);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.chain.valid).toBe(false);
    expect(ergebnis.reason).toMatch(/Hash-Kette/);
  });

  it('erkennt eine Manipulation an manifest.json (Signatur bricht)', () => {
    const sessionDir = createSession();
    const pack = buildAuditPack(sessionDir, { root });
    // tool_version im Manifest ändern — Kette/Datei-Hashes bleiben gültig,
    // aber die kanonischen Bytes und damit die Signatur passen nicht mehr.
    const manipuliert = repackMitAenderung(pack.zipBytes, 'manifest.json', (b) => {
      const text = b.toString('utf8').replace('"tool_version": "0.1.0"', '"tool_version": "9.9.9"');
      return Buffer.from(text, 'utf8');
    });
    const ergebnis = verifyAuditPack(manipuliert);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.signature.valid).toBe(false);
    expect(ergebnis.reason).toMatch(/Signatur/);
  });

  it('erkennt eine fremd signierte / mit anderem Schlüssel geprüfte Signatur (abweichender Fingerprint)', () => {
    const sessionDir = createSession();
    const pack = buildAuditPack(sessionDir, { root });
    const fremd = generateKeyPairSync('ed25519');
    const fremdPem = fremd.publicKey.export({ type: 'spki', format: 'pem' }) as string;
    const ergebnis = verifyAuditPack(pack.zipBytes, { publicKeyPem: fremdPem });
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.signature.valid).toBe(false);
    expect(ergebnis.fingerprint).not.toBe(pack.fingerprint);
  });

  it('erkennt eine ausgetauschte Signatur (manifest.sig überschrieben)', () => {
    const sessionDir = createSession();
    const pack = buildAuditPack(sessionDir, { root });
    const manipuliert = repackMitAenderung(pack.zipBytes, 'manifest.sig', () =>
      Buffer.from(Buffer.alloc(64, 0x00).toString('base64'), 'utf8'),
    );
    const ergebnis = verifyAuditPack(manipuliert);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.signature.valid).toBe(false);
  });

  // Regression:
  // Belege unter evidence/ waren durch NICHTS gedeckt — ein umgeschriebener Diff
  // bestand die Prüfung als GÜLTIG. Seit dem Beleg-Anchoring in manifest.files
  // muss jede Änderung an einem Beleg als Hash-Abweichung UNGÜLTIG ergeben.
  it('erkennt eine Manipulation an einem evidence/-Beleg (Datei-Hash bricht)', () => {
    const sessionDir = createSession();
    const pack = buildAuditPack(sessionDir, { root });
    const diffPfad = [...readZipToMap(pack.zipBytes).keys()].find((k) =>
      k.startsWith('evidence/diffs/'),
    );
    expect(diffPfad, 'Diff-Beleg muss im Pack sein').toBeDefined();
    const manipuliert = repackMitAenderung(pack.zipBytes, diffPfad as string, () =>
      // Angreifer entfernt/ersetzt die real hinzugefügte Zeile im Diff.
      Buffer.from('--- a/x\n+++ b/x\n@@ -1 +1 @@\n-alt\n+harmlos\n', 'utf8'),
    );
    const ergebnis = verifyAuditPack(manipuliert);
    expect(ergebnis.valid).toBe(false);
    expect('error' in ergebnis.manifestHashes).toBe(false);
    if (!('error' in ergebnis.manifestHashes)) {
      expect(ergebnis.manifestHashes.mismatches.length).toBeGreaterThan(0);
    }
    expect(ergebnis.reason).toMatch(/Manifest-Datei-Hashes/);
  });

  // Regression: eine NEUE, nicht in manifest.files gelistete Datei ließ sich
  // unbemerkt ins Pack einschleusen. Fail-closed-Enumeration lehnt sie nun ab.
  it('erkennt eine eingeschleuste, nicht verankerte Datei (Enumeration fail-closed)', () => {
    const sessionDir = createSession();
    const pack = buildAuditPack(sessionDir, { root });
    const map = readZipToMap(pack.zipBytes);
    map.set('evidence/command-output/fake.txt', Buffer.from('gefaelschter Beleg\n', 'utf8'));
    const manipuliert = buildZip([...map.entries()].map(([p, bytes]) => ({ path: p, bytes })));
    const ergebnis = verifyAuditPack(manipuliert);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.unanchored).toContain('evidence/command-output/fake.txt');
    expect(ergebnis.reason).toMatch(/Nicht verankerte Pack-Einträge/);
  });
});

describe('verifyAuditPack: offene (nicht versiegelte) Session', () => {
  // Regression: ein Pack einer
  // OFFENEN Session hat keinen signierten Längenanker und keine verankerten
  // Belege — der Empfänger MUSS gewarnt werden statt nur „GÜLTIG" zu sehen.
  it('warnt vor entfernbaren Trailing-Events und nicht versiegelten Belegen', () => {
    const sessionDir = createSession({ finalize: false });
    const pack = buildAuditPack(sessionDir, { root });
    const ergebnis = verifyAuditPack(pack.zipBytes);
    expect(ergebnis.valid).toBe(true);
    expect(ergebnis.warnings.length).toBeGreaterThan(0);
    expect(ergebnis.warnings.join(' ')).toMatch(/nicht finalisiert|Trailing/i);
  });
});
