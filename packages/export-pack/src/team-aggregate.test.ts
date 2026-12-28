import { appendFileSync, mkdtempSync, rmSync } from 'node:fs';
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

import { buildAuditPack } from './audit-pack.js';
import { aggregateTeam, parseTrustMap, type PackSource } from './team-aggregate.js';
import { buildZip } from './zip-writer.js';
import { readZipToMap } from './zip-reader.js';

let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-team-'));
  ensureKeyPair(root);
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function ev(
  sessionId: string,
  typ: AuditEventInput['event_type'],
  when: string,
  extra: Partial<AuditEventInput> = {},
): AuditEventInput {
  return {
    schema_version: SCHEMA_VERSION,
    event_id: newEventId(),
    event_type: typ,
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-opus' },
    session: { session_id: sessionId, cwd: '/tmp/projekt' },
    time: { observed_at: when },
    risk: { score: 0, level: 'none', signals: [] },
    explanation: { summary: 'Testereignis.', basis: ['event_type'] },
    ...extra,
  };
}

interface SessionOpts {
  sessionId: string;
  workspace: string;
  /** Wenn true, wird die Session mit riskanten Events + Redaktionen bestückt. */
  reich?: boolean;
  /** Optionaler eigener Root (für einen zweiten Signer). */
  root?: string;
  /** Wenn true, wird die Session NICHT finalisiert (offen, nicht versiegelt). */
  offen?: boolean;
}

/** Baut ein finalisiertes, signiertes Pack; liefert PackSource + Fingerprint. */
function makePack(opts: SessionOpts): { source: PackSource; fingerprint: string } {
  const r = opts.root ?? root;
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-opus' },
    sessionId: opts.sessionId,
    cwd: '/tmp/projekt',
    workspace: opts.workspace,
    root: r,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  const sid = store.sessionId;
  store.appendEvent(ev(sid, 'session.start', '2026-07-05T12:00:00.000Z'));

  if (opts.reich === true) {
    store.appendEvent(
      ev(sid, 'tool.post', '2026-07-05T12:00:01.000Z', {
        tool: {
          name: 'Edit',
          input_redacted: { file_path: '/tmp/projekt/a.ts' },
          response_redacted: {},
        },
      }),
    );
    store.appendEvent(
      ev(sid, 'tool.post', '2026-07-05T12:00:02.000Z', {
        tool: { name: 'Bash', input_redacted: { command: 'npm test' }, response_redacted: {} },
      }),
    );
    store.appendEvent(
      ev(sid, 'approval.requested', '2026-07-05T12:00:03.000Z', {
        tool: { name: 'Bash', input_redacted: { command: 'git push' }, response_redacted: {} },
        risk: { score: 60, level: 'high', signals: ['git-force-push'] },
      }),
    );
    store.appendEvent(
      ev(sid, 'approval.blocked', '2026-07-05T12:00:04.000Z', {
        tool: {
          name: 'Bash',
          input_redacted: { command: 'rm x' },
          response_redacted: {},
          use_id: 'toolu_1',
        },
        risk: { score: 90, level: 'critical', signals: ['destructive-mass-delete'] },
      }),
    );
    store.appendEvent(
      ev(sid, 'redaction.applied', '2026-07-05T12:00:05.000Z', {
        risk: { score: 0, level: 'none', signals: ['secret-fund:api-key'] },
      }),
    );
    // Zwei Redaktions-Zeilen VOR finalize schreiben (werden ins Manifest gehasht).
    const redPfad = path.join(store.sessionDir, 'redactions.jsonl');
    appendFileSync(redPfad, `${JSON.stringify({ kind: 'secret', pattern: 'api-key' })}\n`);
    appendFileSync(redPfad, `${JSON.stringify({ kind: 'secret', pattern: 'password' })}\n`);
  }

  if (opts.offen !== true) {
    store.appendEvent(ev(sid, 'session.end', '2026-07-05T12:05:00.000Z'));
    store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  }

  const pack = buildAuditPack(store.sessionDir, { root: r });
  return {
    source: { label: `${opts.workspace}__${opts.sessionId}.zip`, bytes: pack.zipBytes },
    fingerprint: pack.fingerprint,
  };
}

describe('aggregateTeam: gültige Packs', () => {
  it('zählt gültige Packs, gruppiert Maschine+Projekt und summiert Kennzahlen', () => {
    const a = makePack({ sessionId: 'sess-a', workspace: 'projekt-alpha', reich: true });
    const b = makePack({ sessionId: 'sess-b', workspace: 'projekt-beta' });

    const agg = aggregateTeam([a.source, b.source]);

    expect(agg.packsTotal).toBe(2);
    expect(agg.packsValid).toBe(2);
    expect(agg.packsRejected).toBe(0);
    expect(agg.projects).toEqual(['projekt-alpha', 'projekt-beta']);
    // Beide auf DIESER Maschine → genau ein pseudonymisierter Maschinenname.
    expect(agg.machines).toHaveLength(1);
    expect(agg.machines[0]).toMatch(/^sha256:[0-9a-f]{16}$/);

    // Summen: reiche Session trägt die Kennzahlen bei, leere Session 0.
    expect(agg.totals.filesChanged).toBe(1);
    expect(agg.totals.commandsRun).toBe(1);
    expect(agg.totals.riskyActions).toBe(2);
    expect(agg.totals.blockedActions).toBe(1);
    expect(agg.totals.approvalRequests).toBe(1);
    expect(agg.totals.redactions).toBe(2);
    expect(agg.totals.sessions).toBe(2);

    // Zwei Rollups (ein Maschinenname × zwei Projekte).
    expect(agg.rollups).toHaveLength(2);
    const alpha = agg.rollups.find((r) => r.workspace === 'projekt-alpha');
    expect(alpha?.metrics.riskyActions).toBe(2);
    expect(alpha?.earliest).toBe('2026-07-05T12:00:00.000Z');
    expect(alpha?.latest).toBe('2026-07-05T12:05:00.000Z');
  });

  it('liest die Aktion älterer Akten aus policy-decisions.jsonl im Pack', () => {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: '1.0.0', model: 'm' },
      sessionId: 'alt',
      cwd: '/tmp/projekt',
      workspace: 'w',
      root,
      startedAt: new Date('2026-07-05T12:00:00Z'),
      toolVersion: '0.1.0',
    });
    const sid = store.sessionId;
    const risk: AuditEventInput['risk'] = { score: 9, level: 'critical', signals: ['mkfs'] };
    const wann = '2026-07-05T12:00:01.000Z';
    const geplant = ev(sid, 'tool.pre', wann, {
      tool: { name: 'Bash', input_redacted: { command: 'mkfs x' }, response_redacted: {} },
      risk,
    });
    store.appendEvent(ev(sid, 'session.start', '2026-07-05T12:00:00.000Z'));
    store.appendEvent(geplant);
    store.appendEvent(ev(sid, 'policy.decision', wann, { risk }));
    appendFileSync(
      path.join(store.sessionDir, 'policy-decisions.jsonl'),
      `${JSON.stringify({ event_id: geplant.event_id, aktion: 'block' })}\n`,
    );
    store.appendEvent(ev(sid, 'session.end', '2026-07-05T12:05:00.000Z'));
    store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
    const pack = buildAuditPack(store.sessionDir, { root });
    const agg = aggregateTeam([{ label: 'alt.zip', bytes: pack.zipBytes }]);
    expect(agg.totals.riskyActions).toBe(1);
    expect(agg.totals.blockedActions).toBe(1);
  });

  it('ist deterministisch (zwei Läufe → identisches Aggregat)', () => {
    const a = makePack({ sessionId: 'sess-a', workspace: 'projekt-alpha', reich: true });
    const b = makePack({ sessionId: 'sess-b', workspace: 'projekt-beta' });
    const erste = aggregateTeam([a.source, b.source]);
    const zweite = aggregateTeam([b.source, a.source]); // andere Eingabereihenfolge
    expect(zweite).toEqual(erste);
  });
});

describe('aggregateTeam: Signer & Trust', () => {
  it('markiert Signer nur bei out-of-band-Verankerung als vertraut', () => {
    const a = makePack({ sessionId: 'sess-a', workspace: 'projekt-alpha' });

    // Ohne Trust-Map: unbekannt.
    const ohne = aggregateTeam([a.source]);
    expect(ohne.signers).toHaveLength(1);
    expect(ohne.signers[0]?.fingerprint).toBe(a.fingerprint);
    expect(ohne.signers[0]?.trusted).toBe(false);
    expect(ohne.signers[0]?.name).toBeNull();

    // Mit Trust-Map: vertraut + Name.
    const trust = new Map<string, string>([[a.fingerprint.toLowerCase(), 'Alice']]);
    const mit = aggregateTeam([a.source], { trust });
    expect(mit.signers[0]?.trusted).toBe(true);
    expect(mit.signers[0]?.name).toBe('Alice');
    expect(mit.signers[0]?.packs).toBe(1);
  });

  it('trennt zwei Signer (zwei Schlüsselpaare)', () => {
    const root2 = mkdtempSync(path.join(os.tmpdir(), 'auditwall-team2-'));
    ensureKeyPair(root2);
    try {
      const a = makePack({ sessionId: 'sess-a', workspace: 'projekt-alpha' });
      const b = makePack({ sessionId: 'sess-b', workspace: 'projekt-beta', root: root2 });
      const agg = aggregateTeam([a.source, b.source]);
      expect(agg.packsValid).toBe(2);
      expect(agg.signers).toHaveLength(2);
      expect(agg.signers.map((s) => s.fingerprint).sort()).toEqual(
        [a.fingerprint, b.fingerprint].sort(),
      );
    } finally {
      rmSync(root2, { recursive: true, force: true });
    }
  });
});

describe('aggregateTeam: fail-closed (ungültige Packs werden gelistet, nie gezählt)', () => {
  it('verwirft ein manipuliertes Pack (Byte in events.jsonl gekippt)', () => {
    const a = makePack({ sessionId: 'sess-a', workspace: 'projekt-alpha', reich: true });
    const map = readZipToMap(a.source.bytes);
    const events = Buffer.from(map.get('events.jsonl') as Buffer);
    events[events.length - 5] = (events[events.length - 5] as number) ^ 0x01;
    map.set('events.jsonl', events);
    const kaputt = buildZip([...map.entries()].map(([p, bytes]) => ({ path: p, bytes })));

    const agg = aggregateTeam([{ label: 'manipuliert.zip', bytes: kaputt }]);
    expect(agg.packsValid).toBe(0);
    expect(agg.packsRejected).toBe(1);
    expect(agg.totals.events).toBe(0);
    expect(agg.machines).toHaveLength(0);
    expect(agg.rejectedPacks[0]?.label).toBe('manipuliert.zip');
    expect(agg.rejectedPacks[0]?.reason).toMatch(/Hash-Kette/);
  });

  it('verwirft ein Pack mit nicht verankertem, eingeschleustem Beleg', () => {
    const a = makePack({ sessionId: 'sess-a', workspace: 'projekt-alpha' });
    const map = readZipToMap(a.source.bytes);
    map.set('evidence/command-output/fake.txt', Buffer.from('eingeschleust', 'utf8'));
    const kaputt = buildZip([...map.entries()].map(([p, bytes]) => ({ path: p, bytes })));

    const agg = aggregateTeam([{ label: 'eingeschleust.zip', bytes: kaputt }]);
    expect(agg.packsValid).toBe(0);
    expect(agg.packsRejected).toBe(1);
    expect(agg.rejectedPacks[0]?.reason).toMatch(/verankert|eingeschleust|manifest/i);
  });

  it('verwirft ein unlesbares Archiv, ohne abzustürzen', () => {
    const agg = aggregateTeam([{ label: 'kein-zip.zip', bytes: Buffer.from('das ist kein zip') }]);
    expect(agg.packsValid).toBe(0);
    expect(agg.packsRejected).toBe(1);
    expect(agg.rejectedPacks[0]?.reason).toMatch(/Archiv konnte nicht sicher gelesen werden/);
  });

  it('mischt gültige und ungültige Packs: nur die gültigen zählen', () => {
    const a = makePack({ sessionId: 'sess-a', workspace: 'projekt-alpha', reich: true });
    const agg = aggregateTeam([a.source, { label: 'kaputt.zip', bytes: Buffer.from('nope') }]);
    expect(agg.packsTotal).toBe(2);
    expect(agg.packsValid).toBe(1);
    expect(agg.packsRejected).toBe(1);
    expect(agg.totals.sessions).toBe(1);
  });
});

describe('aggregateTeam: offene (nicht versiegelte) Sessions bleiben als solche sichtbar', () => {
  it('zählt ein Open-Session-Pack, weist es aber gesondert als offen aus', () => {
    const offen = makePack({ sessionId: 'sess-open', workspace: 'projekt-offen', offen: true });
    const agg = aggregateTeam([offen.source]);

    // Es ist gültig signiert (wird gezählt) …
    expect(agg.packsValid).toBe(1);
    expect(agg.packsRejected).toBe(0);
    // … aber als OFFEN separat ausgewiesen (nicht still in die vertrauten Summen gefaltet).
    expect(agg.packsOpen).toBe(1);

    const pack = agg.validPacks[0];
    expect(pack?.finalized).toBe(false);
    // Der bereits berechnete Vorbehalt bleibt erhalten (nicht verworfen).
    expect(pack?.warnings.join(' ')).toMatch(/Offene .*Session|tamper-evident/i);
  });

  it('trennt versiegelte von offenen Packs (nur offene erhöhen packsOpen)', () => {
    const versiegelt = makePack({ sessionId: 'sess-zu', workspace: 'projekt-zu' });
    const offen = makePack({ sessionId: 'sess-open', workspace: 'projekt-offen', offen: true });
    const agg = aggregateTeam([versiegelt.source, offen.source]);

    expect(agg.packsValid).toBe(2);
    expect(agg.packsOpen).toBe(1);
    expect(agg.validPacks.filter((p) => !p.finalized).map((p) => p.workspace)).toEqual([
      'projekt-offen',
    ]);
    // Ein eingeschleuster Beleg in einer OFFENEN Session wird von verifyAuditPack
    // (offene Session) nicht als unanchored enumeriert — genau deshalb MUSS die
    // Offen-Kennzeichnung sichtbar sein, damit die Zahlen nicht als belastbar gelten.
    expect(agg.packsOpen).toBeGreaterThan(0);
  });
});

describe('parseTrustMap', () => {
  it('liest die Objekt-Map fingerprint → Name', () => {
    const map = parseTrustMap({ 'SHA256:AA:BB': 'Alice', 'sha256:cc': 'Bob' });
    expect(map.get('sha256:aa:bb')).toBe('Alice');
    expect(map.get('sha256:cc')).toBe('Bob');
  });

  it('liest die signers-Array-Form', () => {
    const map = parseTrustMap({
      signers: [{ fingerprint: 'sha256:aa', name: 'Alice' }, { fingerprint: 'sha256:bb' }],
    });
    expect(map.get('sha256:aa')).toBe('Alice');
    // Ohne Name → Fingerprint als Fallback-Wert.
    expect(map.get('sha256:bb')).toBe('sha256:bb');
  });

  it('wirft bei unbrauchbarer Struktur', () => {
    expect(() => parseTrustMap('nur ein string')).toThrow(/Format/);
  });
});
