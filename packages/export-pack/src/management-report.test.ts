import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  SCHEMA_VERSION,
  SessionStore,
  ensureKeyPair,
  loadSession,
  newEventId,
  type AuditEventInput,
} from '@auditwall/audit-store';

import {
  buildManagementReport,
  buildManagementReportModel,
  renderManagementHtml,
  renderManagementPdf,
} from './management-report.js';

let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-mgmt-'));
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

/** Legt eine Session mit Datei-Änderung, Kommando, Risiko und Redaktion an. */
function richSession(): string {
  ensureKeyPair(root);
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    sessionId: 'sess-mgmt-1',
    cwd: '/tmp/projekt',
    workspace: 'firma-x',
    root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  const sid = store.sessionId;
  store.appendEvent(base(sid, 'session.start'));
  store.appendEvent({
    ...base(sid, 'tool.post'),
    tool: {
      name: 'Edit',
      input_redacted: { file_path: '/tmp/projekt/src/auth.ts' },
      response_redacted: {},
    },
  });
  store.appendEvent({
    ...base(sid, 'tool.post'),
    tool: { name: 'Bash', input_redacted: { command: 'npm test' }, response_redacted: {} },
    time: { observed_at: '2026-07-05T12:01:00.000Z' },
  });
  store.appendEvent({
    ...base(sid, 'tool.post'),
    tool: { name: 'Bash', input_redacted: { command: 'rm -rf build' }, response_redacted: {} },
    time: { observed_at: '2026-07-05T12:02:00.000Z' },
    risk: { score: 8, level: 'high', signals: ['destruktiv:rm-rf'] },
  });
  store.appendEvent({
    ...base(sid, 'redaction.applied'),
    time: { observed_at: '2026-07-05T12:03:00.000Z' },
    risk: { score: 1, level: 'low', signals: ['secret-fund:aws-access-key'] },
  });
  store.appendEvent(base(sid, 'session.end'));
  store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  return store.sessionDir;
}

/** Session mit Prompts, sensiblem Code, Tests, blockierter Aktion und Abschluss. */
function narrativeSession(): string {
  ensureKeyPair(root);
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    sessionId: 'sess-mgmt-2',
    cwd: '/tmp/projekt',
    workspace: 'firma-y',
    root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  const sid = store.sessionId;
  store.appendEvent(base(sid, 'session.start'));
  store.appendEvent(base(sid, 'prompt.user'));
  store.appendEvent(base(sid, 'prompt.user'));
  store.appendEvent({
    ...base(sid, 'tool.post'),
    tool: {
      name: 'Edit',
      input_redacted: { file_path: '/tmp/projekt/src/pay.ts' },
      response_redacted: {},
    },
    risk: { score: 6, level: 'high', signals: ['sensitive-code-area'] },
  });
  store.appendEvent({
    ...base(sid, 'tool.post'),
    tool: { name: 'Bash', input_redacted: { command: 'vitest run' }, response_redacted: {} },
    time: { observed_at: '2026-07-05T12:01:00.000Z' },
  });
  store.appendEvent({
    ...base(sid, 'approval.blocked'),
    time: { observed_at: '2026-07-05T12:02:00.000Z' },
    tool: {
      name: 'Bash',
      input_redacted: { command: 'rm -r ../alt' },
      response_redacted: {},
      use_id: 'toolu_1',
    },
    risk: {
      score: 9,
      level: 'critical',
      signals: ['destructive-mass-delete', 'delete-outside-workspace'],
    },
  });
  store.appendEvent({
    ...base(sid, 'redaction.applied'),
    time: { observed_at: '2026-07-05T12:03:00.000Z' },
    risk: { score: 1, level: 'low', signals: ['secret-fund:github-token'] },
  });
  store.appendEvent(base(sid, 'assistant.message'));
  store.appendEvent(base(sid, 'session.end'));
  store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  return store.sessionDir;
}

/** Eine gefährliche Aktion, über die nur eine Regelprüfung vorliegt. */
function policyDecisionSession(): string {
  ensureKeyPair(root);
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    sessionId: 'sess-mgmt-3',
    cwd: '/tmp/projekt',
    workspace: 'firma-z',
    root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  const sid = store.sessionId;
  store.appendEvent(base(sid, 'session.start'));
  store.appendEvent(base(sid, 'prompt.user'));
  store.appendEvent({
    ...base(sid, 'policy.decision'),
    time: { observed_at: '2026-07-05T12:01:00.000Z' },
    risk: {
      score: 9,
      level: 'critical',
      signals: ['destructive-mass-delete', 'delete-outside-workspace'],
    },
  });
  store.appendEvent(base(sid, 'session.end'));
  store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  return store.sessionDir;
}

/**
 * Bildet reale Claude-Code-Aufzeichnung nach: Pro riskanter Aktion mehrere
 * Ereignisse zum EXAKT gleichen Zeitstempel (tool.pre + policy.decision, gleiche
 * Signale) PLUS eine harmlose Routine-Prüfung (policy.decision ohne erhöhtes
 * Risiko). Erwartung: 2 entdoppelte Risiko-Aktionen, die Routine-Prüfung zählt
 * NICHT mit.
 */
function selfAuditSession(): string {
  ensureKeyPair(root);
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: '1.0.0', model: 'claude-sonnet' },
    sessionId: 'sess-mgmt-4',
    cwd: '/tmp/projekt',
    workspace: 'firma-self',
    root,
    startedAt: new Date('2026-07-05T12:00:00Z'),
    toolVersion: '0.1.0',
  });
  const sid = store.sessionId;
  store.appendEvent(base(sid, 'session.start'));
  store.appendEvent(base(sid, 'prompt.user'));
  // Aktion 1 (kritisch): gleichzeitiges Paar tool.pre + policy.decision.
  const t1 = '2026-07-05T12:01:16.251Z';
  store.appendEvent({
    ...base(sid, 'tool.pre'),
    time: { observed_at: t1 },
    tool: { name: 'Edit', input_redacted: { file_path: '/etc/x' }, response_redacted: {} },
    risk: { score: 9, level: 'critical', signals: ['write-outside-workspace'] },
  });
  store.appendEvent({
    ...base(sid, 'policy.decision'),
    time: { observed_at: t1 },
    risk: { score: 9, level: 'critical', signals: ['write-outside-workspace'] },
  });
  // Aktion 2 (mittel): gleichzeitiges Paar tool.pre + policy.decision.
  const t2 = '2026-07-05T12:02:56.583Z';
  store.appendEvent({
    ...base(sid, 'tool.pre'),
    time: { observed_at: t2 },
    tool: { name: 'Bash', input_redacted: { command: 'node -e "x"' }, response_redacted: {} },
    risk: { score: 5, level: 'medium', signals: ['interpreter-inline-code'] },
  });
  store.appendEvent({
    ...base(sid, 'policy.decision'),
    time: { observed_at: t2 },
    risk: { score: 5, level: 'medium', signals: ['interpreter-inline-code'] },
  });
  // Harmlose Routine-Prüfung: policy.decision OHNE erhöhtes Risiko (zählt nicht).
  store.appendEvent({
    ...base(sid, 'policy.decision'),
    time: { observed_at: '2026-07-05T12:03:00.000Z' },
    risk: { score: 0, level: 'none', signals: [] },
  });
  store.appendEvent(base(sid, 'assistant.message'));
  store.appendEvent(base(sid, 'session.end'));
  store.finalizeSession({ endedAt: new Date('2026-07-05T12:05:00Z') });
  return store.sessionDir;
}

describe('Management-Report: Entdopplung realer Claude-Code-Daten', () => {
  it('entdoppelt gleichzeitige Facetten (tool.pre + policy.decision) zu EINER Aktion', () => {
    const { events, manifest } = loadSession(selfAuditSession());
    const model = buildManagementReportModel(events, manifest, { chainStatus: 'gültig' });
    // 4 erhöhte Roh-Events (2×kritisch + 2×mittel) → 2 entdoppelte Risiko-Aktionen.
    expect(model.risks).toHaveLength(2);
    expect(model.risks[0]?.stufe).toBe('critical');
    expect(model.risks[1]?.stufe).toBe('medium');
  });

  it('zählt eine harmlose Routine-Prüfung (policy.decision ohne Risiko) NICHT mit', () => {
    const { events, manifest } = loadSession(selfAuditSession());
    const model = buildManagementReportModel(events, manifest, { chainStatus: 'gültig' });
    // Die none-policy.decision darf die Risiko-Liste nicht auf 3 aufblähen.
    expect(model.risks).toHaveLength(2);
  });

  it('nennt in Executive Summary, Risiko-Liste und Leicht-erklärt DIESELBE Zahl', () => {
    const { events, manifest } = loadSession(selfAuditSession());
    const model = buildManagementReportModel(events, manifest, { chainStatus: 'gültig' });
    const n = model.risks.length;
    expect(n).toBe(2);
    // Executive Summary nennt exakt n.
    expect(model.executiveSummary.join(' ')).toContain(`${n} Aktionen mit erhöhtem Risiko`);
    const erzaehlung = model.plainLanguageSteps.join('\n');
    expect(erzaehlung).toContain(`Bei ${n} Aktionen wurde ein erhöhtes Risiko festgestellt`);
    // Weder Sperre noch Ablehnung sind belegt.
    expect(erzaehlung).not.toMatch(/gesperrt|abgelehnt|verweigert|eingegriffen/);
  });

  it('bevorzugt das aussagekräftige Werkzeug-Ereignis als Repräsentant (nicht die generische Regel)', () => {
    const { events, manifest } = loadSession(selfAuditSession());
    const model = buildManagementReportModel(events, manifest, { chainStatus: 'gültig' });
    // Aktion 1 wird über das tool.pre beschrieben, nicht über die generische
    // „Aktion durch eine Sicherheitsregel geprüft"-Formulierung.
    expect(model.risks[0]?.beschreibung).toBe('Datei ändern: /etc/x');
  });

  it('sagt bei einem Patch über mehrere Dateien, dass es mehr als eine war', () => {
    const { events, manifest } = loadSession(selfAuditSession());
    const patch = '*** Update File: /etc/x\n*** Add File: /etc/y\n*** Delete File: /etc/z';
    const tool = {
      name: 'apply_patch',
      input_redacted: { command: patch },
      response_redacted: {},
    };
    const mitPatch = events.map((event) =>
      event.tool?.name === 'Edit' ? { ...event, tool } : event,
    );
    const model = buildManagementReportModel(mitPatch, manifest, { chainStatus: 'gültig' });
    expect(model.risks[0]?.beschreibung).toBe('Datei ändern: /etc/x und 2 weitere');
  });
});

describe('buildManagementReportModel', () => {
  it('sagt bei einer Folgeakte, dass der frühere Teil der Sitzung fehlt', () => {
    const { events, manifest } = loadSession(richSession());
    const fragen = (liste: typeof events): string =>
      buildManagementReportModel(liste, manifest, { chainStatus: 'gültig' }).openQuestions.join(
        ' ',
      );
    expect(fragen(events)).not.toContain('frühere Akte');
    const [erstes, ...rest] = events;
    if (erstes === undefined) throw new Error('Testakte ist leer');
    const continues = { folder: 'alte-akte', event_hash: `sha256:${'a'.repeat(64)}` };
    expect(fragen([{ ...erstes, start: { continues } }, ...rest])).toContain(
      'setzt eine frühere Akte derselben Sitzung fort (alte-akte)',
    );
  });

  it('leitet Aktivität, Risiken und Redaktionen korrekt ab', () => {
    const { events, manifest } = loadSession(richSession());
    const model = buildManagementReportModel(events, manifest, { chainStatus: 'gültig' });
    expect(model.activity.filesChanged).toBe(1);
    expect(model.activity.commandsRun).toBe(2);
    expect(model.risks.some((r) => r.stufe === 'high')).toBe(true);
    expect(model.redactionCount).toBe(1);
    expect(model.secretPatterns).toContain('aws-access-key');
    expect(model.executiveSummary.length).toBeGreaterThanOrEqual(3);
    expect(model.recommendations.length).toBeGreaterThan(0);
    expect(model.openQuestions.length).toBeGreaterThan(0);
  });

  it('ist robust bei einer leeren Event-Liste (kein Absturz)', () => {
    const { manifest } = loadSession(richSession());
    const model = buildManagementReportModel([], manifest);
    expect(model.eventCount).toBe(0);
    expect(model.risks).toEqual([]);
    expect(model.chainStatus).toBe('nicht geprüft');
    // „Leicht erklärt" bleibt robust: genau ein erklärender Satz, kein Absturz.
    expect(model.plainLanguageSteps).toHaveLength(1);
    expect(model.plainLanguageSteps[0]).toContain('keine Ereignisse');
  });

  it('gibt jedem Risiko einen Klartext zusätzlich zum rohen Kürzel', () => {
    const { events, manifest } = loadSession(narrativeSession());
    const model = buildManagementReportModel(events, manifest, { chainStatus: 'gültig' });
    expect(model.risks.length).toBeGreaterThan(0);
    for (const r of model.risks) {
      expect(r.klartext.length).toBeGreaterThan(0);
      // Der Klartext ist nie bloß das aneinandergehängte rohe Kürzel.
      expect(r.klartext).not.toBe(r.signale.join(', '));
    }
    const blockiert = model.risks.find((r) => r.signale.includes('destructive-mass-delete'));
    expect(blockiert?.klartext).toContain('gelöscht');
  });

  it('baut die „Leicht erklärt"-Erzählung aus belegbaren Ereignissen', () => {
    const { events, manifest } = loadSession(narrativeSession());
    const model = buildManagementReportModel(events, manifest, { chainStatus: 'gültig' });
    const erzaehlung = model.plainLanguageSteps.join('\n');
    expect(model.plainLanguageSteps.length).toBeGreaterThan(3);
    expect(erzaehlung).toContain('Eine Person hat der KI 2 Aufgaben');
    expect(erzaehlung).toContain('Die KI hat 1 Datei geändert und 1 Kommando ausgeführt.');
    expect(erzaehlung).toContain('Tests laufen lassen');
    expect(erzaehlung).toContain('Eine Aktion wurde abgelehnt und nicht ausgeführt.');
    expect(erzaehlung).toContain('gelöscht');
    expect(erzaehlung).toContain('unkenntlich gemacht');
    expect(erzaehlung).toContain('zusammengefasst');
  });

  it('erfindet keine Schritte bei einer Ein-Ereignis-Sitzung (robust)', () => {
    const { manifest } = loadSession(richSession());
    const nurStart = loadSession(richSession()).events.slice(0, 1);
    const model = buildManagementReportModel(nurStart, manifest);
    expect(model.plainLanguageSteps.length).toBeGreaterThanOrEqual(1);
    // Kein Absturz, immer mindestens ein Satz.
    expect(model.plainLanguageSteps.every((s) => s.length > 0)).toBe(true);
  });

  it('nennt eine Ablehnung auch ohne erhöhtes Risiko und zählt Fehlschläge als ausgeführt', () => {
    const { manifest } = loadSession(richSession());
    const integrity = { prev_event_hash: 'sha256:0', event_hash: 'sha256:0' };
    const aufruf = (typ: AuditEventInput['event_type'], command: string, use_id: string) => ({
      ...base('s', typ),
      tool: { name: 'Bash', input_redacted: { command }, response_redacted: {}, use_id },
      integrity,
    });
    const model = buildManagementReportModel(
      [aufruf('approval.blocked', 'ls', 'a'), aufruf('tool.error', 'npm test', 'b')],
      manifest,
    );
    expect(model.risks.map((r) => r.ausgang)).toEqual(['abgelehnt, nicht ausgeführt']);
    expect(model.activity).toMatchObject({ toolCalls: 1, commandsRun: 1, toolErrors: 1 });
  });

  it('nennt Tests erst, wenn ein Ergebnis vorliegt', () => {
    const { manifest } = loadSession(richSession());
    const aufruf = (typ: AuditEventInput['event_type']) => ({
      ...base('s', typ),
      tool: { name: 'Bash', input_redacted: { command: 'npm test' }, response_redacted: {} },
      integrity: { prev_event_hash: 'sha256:0', event_hash: 'sha256:0' },
    });
    const schritte = (typ: AuditEventInput['event_type']): string =>
      buildManagementReportModel([aufruf(typ)], manifest).plainLanguageSteps.join('\n');
    expect(schritte('tool.pre')).not.toContain('Tests laufen lassen');
    expect(schritte('tool.post')).toContain('Tests laufen lassen');
  });

  it('behauptet aus einer Regelprüfung allein weder Sperre noch Ablehnung', () => {
    const { events, manifest } = loadSession(policyDecisionSession());
    const model = buildManagementReportModel(events, manifest, { chainStatus: 'gültig' });
    const erzaehlung = model.plainLanguageSteps.join('\n');
    expect(erzaehlung).toContain('Bei einer Aktion wurde ein erhöhtes Risiko festgestellt');
    expect(erzaehlung).toContain('Es sollten viele Dateien auf einmal gelöscht werden.');
    expect(erzaehlung).not.toMatch(/gesperrt|abgelehnt|verweigert|verhindert|eingegriffen/);
  });

  it('erzeugt KEINEN Eingriff-Schritt, wenn keine Regel eingriff (nur generischer Hinweis)', () => {
    // richSession hat ein hohes Risiko (rm -rf build), aber KEIN policy.decision/approval.blocked.
    const { events, manifest } = loadSession(richSession());
    const model = buildManagementReportModel(events, manifest, { chainStatus: 'gültig' });
    const erzaehlung = model.plainLanguageSteps.join('\n');
    expect(erzaehlung).not.toContain('eingegriffen');
    expect(erzaehlung).not.toContain('weiteren');
    expect(erzaehlung).toContain('Bei einer Aktion wurde ein erhöhtes Risiko festgestellt');
  });

  it('löst Singular/Plural in der Executive Summary korrekt auf (keine „(se)/(en)")', () => {
    const { events, manifest } = loadSession(richSession());
    const model = buildManagementReportModel(events, manifest, { chainStatus: 'gültig' });
    const zusammenfassung = model.executiveSummary.join(' ');
    expect(zusammenfassung).toContain('6 Ereignisse');
    expect(zusammenfassung).toContain('1 Datei-Änderung und 2 ausgeführte Kommandos');
    expect(zusammenfassung).not.toContain('(se)');
    expect(zusammenfassung).not.toContain('(en)');
    expect(zusammenfassung).not.toContain('(s)');
    // Singular-Auflösung mit passendem Verb bei genau einem Ereignis.
    const einModell = buildManagementReportModel(events.slice(0, 1), manifest);
    expect(einModell.executiveSummary.join(' ')).toContain('wurde 1 Ereignis');
  });
});

describe('renderManagementHtml', () => {
  it('enthält Executive Summary, Risiken und Empfehlungen', () => {
    const { events, manifest } = loadSession(richSession());
    const html = renderManagementHtml(
      buildManagementReportModel(events, manifest, { chainStatus: 'gültig' }),
    );
    expect(html).toContain('Executive Summary');
    expect(html).toContain('Risiken');
    expect(html).toContain('Empfehlungen');
    expect(html).toContain('Offene Fragen');
    expect(html).toContain('keine Daten übertragen');
  });

  it('ist self-contained: KEINE Remote-Referenz (kein http, kein externes script/link)', () => {
    const { events, manifest } = loadSession(richSession());
    const html = renderManagementHtml(buildManagementReportModel(events, manifest));
    expect(html).not.toMatch(/https?:\/\//);
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/<link\b/i);
    expect(html).not.toMatch(/url\(\s*['"]?https?:/i);
    expect(html).not.toMatch(/@import/i);
  });

  it('escapt HTML-Sonderzeichen aus Feldwerten (keine Injection)', () => {
    const { events, manifest } = loadSession(richSession());
    const bösesManifest = { ...manifest, workspace: '<script>alert(1)</script>' };
    const html = renderManagementHtml(buildManagementReportModel(events, bösesManifest));
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;');
  });

  it('enthält die „Leicht erklärt"-Sektion direkt nach der Executive Summary', () => {
    const { events, manifest } = loadSession(narrativeSession());
    const html = renderManagementHtml(
      buildManagementReportModel(events, manifest, { chainStatus: 'gültig' }),
    );
    expect(html).toContain('Leicht erklärt');
    expect(html).toContain('<ol class="leicht">');
    // Reihenfolge: Executive Summary → Leicht erklärt → Was wurde gemacht?
    const idxSummary = html.indexOf('Executive Summary');
    const idxLeicht = html.indexOf('Leicht erklärt');
    const idxWas = html.indexOf('Was wurde gemacht?');
    expect(idxSummary).toBeLessThan(idxLeicht);
    expect(idxLeicht).toBeLessThan(idxWas);
    // Verständlicher Erzählton vorhanden.
    expect(html).toContain('Eine Aktion wurde abgelehnt und nicht ausgeführt.');
  });

  it('zeigt in der Risiko-Tabelle Klartext UND das rohe Kürzel (in Klammern)', () => {
    const { events, manifest } = loadSession(narrativeSession());
    const html = renderManagementHtml(
      buildManagementReportModel(events, manifest, { chainStatus: 'gültig' }),
    );
    expect(html).toContain('Es sollten viele Dateien auf einmal gelöscht werden.');
    expect(html).toContain('(destructive-mass-delete, delete-outside-workspace)');
  });

  it('bleibt self-contained (keine Remote-Referenz) auch mit den neuen Sektionen', () => {
    const { events, manifest } = loadSession(narrativeSession());
    const html = renderManagementHtml(buildManagementReportModel(events, manifest));
    expect(html).not.toMatch(/https?:\/\//);
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/<link\b/i);
  });

  it('ist deterministisch (gleiches Modell → identisches HTML)', () => {
    const { events, manifest } = loadSession(narrativeSession());
    const model = buildManagementReportModel(events, manifest, {
      chainStatus: 'gültig',
      generatedAt: '2026-07-05T12:05:00.000Z',
    });
    expect(renderManagementHtml(model)).toBe(renderManagementHtml(model));
  });
});

describe('renderManagementPdf', () => {
  it('erzeugt ein strukturell valides PDF mit den Kerntexten', () => {
    const { events, manifest } = loadSession(richSession());
    const pdf = renderManagementPdf(
      buildManagementReportModel(events, manifest, { chainStatus: 'gültig' }),
    );
    const text = pdf.toString('latin1');
    expect(text.startsWith('%PDF-')).toBe(true);
    expect(text).toContain('\nxref\n');
    expect(text).toContain('trailer');
    expect(text.trimEnd().endsWith('%%EOF')).toBe(true);
    expect(text).toContain('Management-Report');
    expect(text).toContain('Executive Summary');
    expect(text).toContain('Empfehlungen');
  });

  it('ist deterministisch bei identischem Modell', () => {
    const { events, manifest } = loadSession(richSession());
    const model = buildManagementReportModel(events, manifest, {
      chainStatus: 'gültig',
      generatedAt: '2026-07-05T12:05:00.000Z',
    });
    expect(Buffer.compare(renderManagementPdf(model), renderManagementPdf(model))).toBe(0);
  });

  it('enthält die „Leicht erklärt"-Sektion im PDF', () => {
    const { events, manifest } = loadSession(narrativeSession());
    const pdf = renderManagementPdf(
      buildManagementReportModel(events, manifest, { chainStatus: 'gültig' }),
    );
    const text = pdf.toString('latin1');
    expect(text.startsWith('%PDF-')).toBe(true);
    expect(text.trimEnd().endsWith('%%EOF')).toBe(true);
    // Überschrift der neuen Sektion (Umlaut 'ä' als WinAnsi-Byte 0xE4).
    expect(text).toContain('Leicht erkl');
  });
});

describe('buildManagementReport (HTML + PDF zusammen)', () => {
  it('liefert Modell, HTML und PDF', () => {
    const { events, manifest } = loadSession(richSession());
    const out = buildManagementReport(events, manifest, { chainStatus: 'gültig' });
    expect(out.model.sessionId).toBe(manifest.session.session_id);
    expect(out.html).toContain('Management-Report');
    expect(out.pdf.toString('latin1').startsWith('%PDF-')).toBe(true);
  });
});
