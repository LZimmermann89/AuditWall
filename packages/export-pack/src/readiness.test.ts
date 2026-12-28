import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  SCHEMA_VERSION,
  SESSION_FILES,
  SessionStore,
  ensureKeyPair,
  newEventId,
  type AuditEventInput,
} from '@auditwall/audit-store';

import {
  buildReadinessReport,
  aggregateReadiness,
  READINESS_FOOTER,
  type RawSessionFiles,
} from './readiness.js';

let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-ready-'));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function base(sessionId: string, typ: AuditEventInput['event_type']): AuditEventInput {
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

/** Liest einen Session-Ordner in RawSessionFiles ein. */
function readSession(dir: string, repoHasAiRules?: boolean | null): RawSessionFiles {
  const lese = (name: string): string | null => {
    const p = path.join(dir, name);
    return existsSync(p) ? readFileSync(p, 'utf8') : null;
  };
  return {
    folderName: path.basename(dir),
    manifestJson: lese(SESSION_FILES.manifest),
    eventsJsonl: lese(SESSION_FILES.events),
    hashChainJsonl: lese(SESSION_FILES.hashChain),
    redactionsJsonl: lese(SESSION_FILES.redactions),
    policyDecisionsJsonl: lese(SESSION_FILES.policyDecisions),
    ...(repoHasAiRules !== undefined ? { repoHasAiRules } : {}),
  };
}

/** Baut eine reiche, finalisierte Session und liefert ihren Ordner. */
function richSession(
  id: string,
  opts: { risky?: boolean; secret?: boolean; mcp?: boolean } = {},
): string {
  ensureKeyPair(root);
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    sessionId: id,
    cwd: '/tmp/projekt',
    workspace: 'firma-x',
    root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  const sid = store.sessionId;
  store.appendEvent(base(sid, 'session.start'));
  if (opts.risky === true) {
    store.appendEvent({
      ...base(sid, 'tool.post'),
      tool: { name: 'Bash', input_redacted: { command: 'rm -rf /' }, response_redacted: {} },
      risk: { score: 9, level: 'critical', signals: ['destruktiv:rm-rf-root'] },
    });
  }
  if (opts.mcp === true) {
    store.appendEvent({
      ...base(sid, 'tool.post'),
      tool: { name: 'mcp__db__query', input_redacted: {}, response_redacted: {} },
      risk: { score: 5, level: 'medium', signals: ['mcp'] },
    });
  }
  if (opts.secret === true) {
    // redactions.jsonl direkt beschreiben (wie der Ingest-Pfad es täte).
    writeFileSync(
      path.join(store.sessionDir, SESSION_FILES.redactions),
      JSON.stringify({
        event_id: newEventId(),
        pattern_id: 'aws-access-key',
        severity: 'high',
        location: 'tool.input',
        timestamp: '2026-07-05T12:01:00.000Z',
      }) + '\n',
      'utf8',
    );
  }
  store.appendEvent(base(sid, 'session.end'));
  store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  return store.sessionDir;
}

describe('aggregateReadiness: Aggregation über mehrere Sessions', () => {
  it('zählt Sessions, Agenten, riskante Aktionen, Secrets und MCP-Server', () => {
    const a = readSession(richSession('s1', { risky: true }), false);
    const b = readSession(richSession('s2', { secret: true, mcp: true }), true);
    const data = aggregateReadiness({ workspace: 'firma-x', sessions: [a, b] });
    expect(data.totalSessions).toBe(2);
    expect(data.validSessions).toBe(2);
    expect(data.agents).toContain('claude-code 1.0.0');
    expect(data.riskyActionCount).toBeGreaterThanOrEqual(2); // critical + medium
    expect(data.secretFindingCount).toBe(1);
    expect(data.secretsByPattern[0]?.pattern).toBe('aws-access-key');
    expect(data.mcpServers.some((m) => m.server === 'db')).toBe(true);
    expect(data.stricterModeBlockable).toBeGreaterThanOrEqual(1); // critical, nicht blockiert
    expect(data.reposWithoutAiRules).toContain('/tmp/projekt');
  });

  it('markiert riskante Aktionen ohne Policy-Auswertung als fehlende Policy', () => {
    const a = readSession(richSession('s1', { risky: true }));
    const data = aggregateReadiness({ workspace: 'firma-x', sessions: [a] });
    expect(data.missingPolicies.length).toBeGreaterThan(0);
  });
});

describe('aggregateReadiness: je Aktion, nicht je Ereignis', () => {
  /** Eine Aktion mit Sperrregel; `bindend` sagt, ob der Agent die Sperre erhielt. */
  function sperrregel(agent: string, bindend: boolean, ausgefuehrt: boolean): RawSessionFiles {
    ensureKeyPair(root);
    const wer = { name: agent, version: '1', model: 'm' };
    const store = SessionStore.openSession({
      agent: wer,
      sessionId: `s-${agent}-${String(ausgefuehrt)}`,
      cwd: '/tmp/projekt',
      workspace: 'firma-x',
      root,
      startedAt: new Date('2026-07-05T12:00:00Z'),
      toolVersion: '0.1.0',
    });
    const risk: AuditEventInput['risk'] = { score: 9, level: 'critical', signals: ['mkfs'] };
    const tool = { name: 'Bash', input_redacted: { command: 'mkfs x' }, response_redacted: {} };
    const vor = { ...base(store.sessionId, 'tool.pre'), agent: wer, tool, risk };
    store.appendEvent({ ...base(store.sessionId, 'session.start'), agent: wer });
    store.appendEvent(vor);
    store.appendEvent({
      ...base(store.sessionId, 'policy.decision'),
      agent: wer,
      risk,
      policy: { action: 'block', enforced: bindend, event_ref: vor.event_id },
    });
    if (ausgefuehrt) {
      store.appendEvent({ ...base(store.sessionId, 'tool.post'), agent: wer, tool, risk });
    }
    store.appendEvent({ ...base(store.sessionId, 'session.end'), agent: wer });
    store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
    return readSession(store.sessionDir);
  }

  it('zählt Planung, Prüfung und Ergebnis als eine Aktion', () => {
    const data = aggregateReadiness({
      workspace: 'firma-x',
      sessions: [sperrregel('claude-code', true, false)],
    });
    expect(data.riskyActionCount).toBe(1);
    expect(data.preventedActionCount).toBe(1);
    expect(data.riskyActions).toEqual([{ level: 'critical', label: 'mkfs', count: 1 }]);
    expect(data.stricterModeBlockable).toBe(0);
  });

  it('liest die Aktion älterer Akten aus policy-decisions.jsonl', () => {
    const akte = sperrregel('claude-code', true, false);
    const zeilen = (akte.eventsJsonl ?? '').trim().split('\n');
    const events = zeilen.map((z) => JSON.parse(z) as { event_id: string; policy?: unknown });
    const verweis = events[1]?.event_id;
    for (const event of events) delete event.policy;
    const alt = { ...akte, eventsJsonl: events.map((e) => JSON.stringify(e)).join('\n') };
    const zaehle = (policyDecisionsJsonl: string | null): number =>
      aggregateReadiness({ workspace: 'w', sessions: [{ ...alt, policyDecisionsJsonl }] })
        .preventedActionCount;
    expect(zaehle(null)).toBe(0);
    expect(zaehle(`${JSON.stringify({ event_id: verweis, aktion: 'block' })}\n`)).toBe(1);
  });

  it('verspricht keine Sperre bei Agenten, die sie nicht umsetzen, und meldet die Lücke', () => {
    const { data, markdown, html } = buildReadinessReport({
      workspace: 'firma-x',
      sessions: [sperrregel('aider', false, true)],
    });
    expect(data.preventedActionCount).toBe(0);
    expect(data.unenforcedBlockCount).toBe(1);
    expect(data.stricterModeBlockable).toBe(0);
    expect(markdown).toContain('Sperrregel griff ohne Wirkung auf den Agenten: **1**');
    expect(html).toContain('<b>1</b>Sperrregel ohne Wirkung');
  });

  it.each(['claude-code', 'codex', 'gemini-cli'])(
    'nennt bei %s, was sich mit schärferen Regeln sperren ließe',
    (agent) => {
      const data = aggregateReadiness({
        workspace: 'w',
        sessions: [sperrregel(agent, false, true)],
      });
      expect(data.stricterModeBlockable).toBe(1);
    },
  );
});

describe('aggregateReadiness: Robustheit (leere/kaputte Sessions)', () => {
  it('stürzt bei 0 Sessions nicht ab', () => {
    const data = aggregateReadiness({ workspace: 'leer', sessions: [] });
    expect(data.totalSessions).toBe(0);
    expect(data.validSessions).toBe(0);
    expect(data.riskyActionCount).toBe(0);
    expect(data.agents).toEqual([]);
  });

  it('überspringt kaputte Manifeste und kaputte JSONL-Zeilen', () => {
    const kaputt: RawSessionFiles = {
      folderName: 'kaputt-1',
      manifestJson: '{ das ist kein json',
      eventsJsonl: 'kaputte zeile\n{"auch":"kein event"}\n',
      hashChainJsonl: null,
      redactionsJsonl: 'müll\n',
      policyDecisionsJsonl: null,
    };
    const gut = readSession(richSession('s-ok'), true);
    const data = aggregateReadiness({ workspace: 'firma-x', sessions: [kaputt, gut] });
    expect(data.totalSessions).toBe(2);
    expect(data.validSessions).toBe(1); // nur die gute Session
    expect(data.missingEvidence.some((m) => m.includes('kaputt-1'))).toBe(true);
  });

  it('erkennt eine manipulierte Hash-Kette als fehlenden Nachweis', () => {
    const dir = richSession('s-manip');
    // events.jsonl inhaltlich verändern → Kette bricht.
    const p = path.join(dir, SESSION_FILES.events);
    const inhalt = readFileSync(p, 'utf8').replace('claude-code', 'boese');
    writeFileSync(p, inhalt, 'utf8');
    const data = aggregateReadiness({ workspace: 'firma-x', sessions: [readSession(dir)] });
    expect(data.missingEvidence.some((m) => m.includes('UNGÜLTIG'))).toBe(true);
  });
});

describe('buildReadinessReport: Ausgabe', () => {
  it('Markdown enthält die Pflicht-Fußzeile WORTGETREU', () => {
    const a = readSession(richSession('s1', { risky: true }), false);
    const { markdown } = buildReadinessReport({ workspace: 'firma-x', sessions: [a] });
    expect(markdown).toContain(READINESS_FOOTER);
    expect(markdown).toContain('Es wurden keine Daten übertragen.');
  });

  it('HTML ist self-contained (keine Remote-Referenz) und enthält die Fußzeile', () => {
    const a = readSession(richSession('s1', { secret: true }), true);
    const { html } = buildReadinessReport({ workspace: 'firma-x', sessions: [a] });
    expect(html).not.toMatch(/https?:\/\//);
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/<link\b/i);
    expect(html).toContain('Es wurden keine Daten übertragen.');
  });

  it('nimmt eine optionale Kontaktzeile auf, ohne Daten zu übertragen', () => {
    const a = readSession(richSession('s1'));
    const { markdown } = buildReadinessReport({
      workspace: 'firma-x',
      sessions: [a],
      contactLine: 'Kontakt: audit@example (nur lokal notiert).',
    });
    expect(markdown).toContain('Kontakt: audit@example');
    expect(markdown).toContain(READINESS_FOOTER);
  });

  // Regression: CR/LF in Freitext-
  // Feldern (pattern_id/Signal/Servername) erlaubten den Ausbruch aus der
  // Tabellenzelle und das Einschleusen eines Bildes mit Angreifer-URL in den
  // Markdown-Report — im Widerspruch zu „keine Daten übertragen".
  it('neutralisiert Markdown-Injection über CR/LF und Bild-/Link-Syntax', () => {
    const boese: RawSessionFiles = {
      folderName: 'inject-1',
      manifestJson: null,
      eventsJsonl: null,
      hashChainJsonl: null,
      redactionsJsonl:
        JSON.stringify({ pattern_id: 'aws-key\n![](http://angreifer/beacon.png)' }) + '\n',
      policyDecisionsJsonl: null,
    };
    const { markdown } = buildReadinessReport({ workspace: 'firma-x', sessions: [boese] });
    // Kein Ausbruch in eine eigenständige Zeile …
    expect(markdown).not.toContain('\n![](http://angreifer/beacon.png)');
    // … und auch inline KEINE intakte Bild-Syntax mehr (Klammern escaped),
    // sodass ein Viewer die Angreifer-URL nicht als Bild nachlädt.
    expect(markdown).not.toContain('![](http://angreifer/beacon.png)');
    expect(markdown).not.toMatch(/!\[\]\(http/);
  });

  it('ist deterministisch bei festem Berichtszeitpunkt', () => {
    const a = readSession(richSession('s1', { risky: true }), false);
    const opts = { workspace: 'firma-x', sessions: [a], generatedAt: '2026-07-05T12:05:00.000Z' };
    expect(buildReadinessReport(opts).markdown).toBe(buildReadinessReport(opts).markdown);
  });

  it('bleibt bei einer großen Session linear (kein O(n²))', () => {
    const dir = richSession('s-gross');
    // events.jsonl künstlich vervielfachen (viele gültige Zeilen).
    const eine = readFileSync(path.join(dir, SESSION_FILES.events), 'utf8').split('\n')[0]!;
    const gross = Array.from({ length: 30_000 }, () => eine).join('\n') + '\n';
    const session: RawSessionFiles = {
      folderName: 's-gross',
      manifestJson: readFileSync(path.join(dir, SESSION_FILES.manifest), 'utf8'),
      eventsJsonl: gross,
      hashChainJsonl: null,
      redactionsJsonl: null,
      policyDecisionsJsonl: null,
    };
    const start = Date.now();
    const data = aggregateReadiness({ workspace: 'firma-x', sessions: [session] });
    expect(Date.now() - start).toBeLessThan(3000);
    expect(data.totalSessions).toBe(1);
  });
});
