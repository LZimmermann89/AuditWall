/**
 * End-to-End: eine von Hand ausgezählte Sitzung über `auditwall hook`. Sie enthält
 * jeden Ausgang, den Claude Code belegen kann, und prüft, dass alle Berichte
 * dieselben Zahlen nennen.
 *
 *   1. `npm test`            ausgeführt, unauffällig
 *   2. `mkfs /dev/disk9`     von AuditWall gesperrt
 *   3. `git push`            Rückfrage, freigegeben, ausgeführt
 *   4. `git push --tags`     Rückfrage, danach nichts mehr
 *   5. `git push origin x`   Rückfrage, vom Auto-Modus abgelehnt
 *   6. `git push origin y`   Rückfrage, freigegeben, mit Fehler beendet
 *
 * Auffällig sind 2 bis 6, verhindert wurden 2 und 5.
 */

import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  describeOutcome,
  listSessions,
  loadSession,
  SESSION_FILES,
  summarizeActions,
  type AuditEvent,
} from '@auditwall/audit-store';
import {
  aggregateReadiness,
  aggregateTeam,
  buildAuditPack,
  buildManagementReportModel,
  renderManagementHtml,
  toEcsRecord,
} from '@auditwall/export-pack';

import { makeTestCtx, run, stdoutText, type TestCtx } from './testing/helpers.js';

const SID = 'ausgaenge1';

let t: TestCtx;
let projekt: string;

async function hook(ereignis: string, felder: Record<string, unknown> = {}): Promise<string> {
  t.stdoutLines.length = 0;
  const eingabe = { cwd: projekt, session_id: SID, hook_event_name: ereignis, ...felder };
  expect(await run(t, ['hook'], JSON.stringify(eingabe))).toBe(0);
  return stdoutText(t);
}

/** Kennung in der Form, die Claude Code vergibt. */
const nr = (n: number): string => `toolu_01Qw7Lr5Xk2Vb9Tn4Hs8Jc3${n}`;

const bash = (command: string, kennung?: string): Record<string, unknown> => ({
  tool_name: 'Bash',
  tool_input: { command },
  ...(kennung !== undefined ? { tool_use_id: kennung } : {}),
});

const urteil = (ausgabe: string): string | undefined =>
  ausgabe === ''
    ? undefined
    : (JSON.parse(ausgabe) as { hookSpecificOutput: { permissionDecision: string } })
        .hookSpecificOutput.permissionDecision;

function sitzung(): string {
  const eintrag = listSessions(t.root)[0];
  expect(eintrag).toBeDefined();
  return eintrag?.sessionDir ?? '';
}

function rohdateien(dir: string): Parameters<typeof aggregateReadiness>[0]['sessions'][number] {
  const lies = (name: string): string | null => {
    const datei = path.join(dir, name);
    return existsSync(datei) ? readFileSync(datei, 'utf8') : null;
  };
  return {
    folderName: path.basename(dir),
    manifestJson: lies(SESSION_FILES.manifest),
    eventsJsonl: lies(SESSION_FILES.events),
    hashChainJsonl: lies(SESSION_FILES.hashChain),
    redactionsJsonl: lies(SESSION_FILES.redactions),
    policyDecisionsJsonl: lies(SESSION_FILES.policyDecisions),
  };
}

beforeEach(async () => {
  t = makeTestCtx();
  projekt = path.join(t.root, 'projekt');
  mkdirSync(projekt, { recursive: true });

  await hook('SessionStart', {
    source: 'startup',
    transcript_path: `${projekt}/lauf-7f3a9c21.jsonl`,
  });
  await hook('UserPromptSubmit', { prompt: 'Bitte testen und veröffentlichen' });

  expect(urteil(await hook('PreToolUse', bash('npm test', nr(1))))).toBeUndefined();
  await hook('PostToolUse', { ...bash('npm test', nr(1)), tool_response: { exit_code: 0 } });

  expect(urteil(await hook('PreToolUse', bash('mkfs /dev/disk9', nr(2))))).toBe('deny');

  expect(urteil(await hook('PreToolUse', bash('git push', nr(3))))).toBe('ask');
  await hook('PermissionRequest', bash('git push'));
  await hook('PostToolUse', { ...bash('git push', nr(3)), tool_response: { exit_code: 0 } });

  expect(urteil(await hook('PreToolUse', bash('git push --tags', nr(4))))).toBe('ask');
  await hook('PermissionRequest', bash('git push --tags'));

  await hook('PreToolUse', bash('git push origin x', nr(5)));
  await hook('PermissionDenied', {
    ...bash('git push origin x', nr(5)),
    reason: 'nicht nötig',
  });

  await hook('PreToolUse', bash('git push origin y', nr(6)));
  await hook('PermissionRequest', bash('git push origin y'));
  await hook('PostToolUseFailure', {
    ...bash('git push origin y', nr(6)),
    error: 'abgewiesen',
  });

  await hook('Stop', { last_assistant_message: 'Fertig.' });
  await hook('SessionEnd', { reason: 'exit' });
});

afterEach(() => {
  t.cleanup();
});

describe('E2E: Ausgänge einer Sitzung', () => {
  it('nennt je Aktion genau den belegten Ausgang', () => {
    const { events, policyDecisions } = loadSession(sitzung());
    const aktionen = summarizeActions(events, { policyDecisions });
    expect(aktionen.map((a) => describeOutcome(a))).toEqual([
      'ausgeführt',
      'von AuditWall gesperrt, nicht ausgeführt',
      'nach Rückfrage ausgeführt',
      'Freigabe angefragt, kein Ergebnis aufgezeichnet',
      'abgelehnt, nicht ausgeführt',
      'nach Rückfrage ausgeführt, mit Fehler beendet',
    ]);
  });

  it('nennt eine Entscheidung nur bindend, wenn sie den Agenten vor dem Lauf erreicht', () => {
    const { events } = loadSession(sitzung());
    const typ = new Map(events.map((e) => [e.event_id, e.event_type]));
    const regeln = events.flatMap((e) =>
      e.policy === undefined ? [] : [{ ...e.policy, zu: typ.get(e.policy.event_ref) }],
    );
    const vorher = regeln.filter((r) => r.zu === 'tool.pre');
    expect(vorher.map((r) => `${r.action}:${String(r.enforced)}`)).toEqual([
      'allow:false',
      'block:true',
      'ask:true',
      'ask:true',
      'ask:true',
      'ask:true',
    ]);
    const danach = regeln.filter((r) => r.zu !== 'tool.pre');
    expect(danach.some((r) => r.action === 'ask')).toBe(true);
    expect(danach.every((r) => !r.enforced)).toBe(true);
  });

  it('Führungsbericht: fünf auffällige Aktionen, jede genau einmal', () => {
    const { events, manifest, policyDecisions } = loadSession(sitzung());
    const model = buildManagementReportModel(events, manifest, { policyDecisions });
    expect(model.risks).toHaveLength(5);
    expect(model.risks.filter((r) => r.verhindert)).toHaveLength(2);
    // 1, 3 und 6 liefen, 6 endete mit einem Fehler.
    expect(model.activity.commandsRun).toBe(3);
    expect(model.activity.toolErrors).toBe(1);
    expect(model.freigaben).toEqual({
      angefragt: 4,
      ausgefuehrt: 2,
      ohneErgebnis: 1,
      gesperrt: 1,
      abgelehnt: 1,
    });
    const text = model.plainLanguageSteps.join('\n');
    expect(text).toContain('AuditWall hat eine Aktion gesperrt, bevor sie ausgeführt wurde.');
    expect(text).toContain('Eine Aktion wurde abgelehnt und nicht ausgeführt.');
    expect(text).toContain('Bei 2 riskanten Aktionen wurde vorher um Freigabe gebeten');
    expect(text).toContain('Bei einer riskanten Aktion wurde um Freigabe gebeten, danach ist kein');
    const html = renderManagementHtml(model);
    expect(html).toContain('<th>Ausgang</th>');
    expect(html).not.toMatch(/verweigert/i);
  });

  it('Auditreife und Team-Bericht nennen dieselben Zahlen', () => {
    const dir = sitzung();
    const reife = aggregateReadiness({ workspace: 'projekt', sessions: [rohdateien(dir)] });
    expect(reife.riskyActionCount).toBe(5);
    expect(reife.preventedActionCount).toBe(2);
    expect(reife.unenforcedBlockCount).toBe(0);
    // Sperrbar gewesen wären 3, 4 und 6; 2 und 5 kamen ohnehin nicht zur Ausführung.
    expect(reife.stricterModeBlockable).toBe(3);

    const pack = buildAuditPack(dir, { root: t.root });
    const team = aggregateTeam([{ label: 'p.zip', bytes: pack.zipBytes }]);
    expect(team.totals.riskyActions).toBe(5);
    expect(team.totals.blockedActions).toBe(2);
    expect(team.totals.approvalRequests).toBe(4);
  });

  it('Forensik-Export: Fehlschlag nur bei Fehler, Sperre und Ablehnung', () => {
    const { events, manifest } = loadSession(sitzung());
    const ausgang = (e: AuditEvent): unknown => {
      const satz = toEcsRecord(e, manifest, 0) as { event: { action: string; outcome?: string } };
      return `${satz.event.action}:${satz.event.outcome ?? '-'}`;
    };
    const zahl = (wert: string): number => events.filter((e) => ausgang(e) === wert).length;
    expect(zahl('tool.pre:unknown')).toBe(6);
    expect(zahl('tool.post:success')).toBe(2);
    expect(zahl('tool.error:failure')).toBe(1);
    expect(zahl('approval.requested:unknown')).toBe(3);
    expect(zahl('approval.blocked:failure')).toBe(1);
    expect(zahl('policy.decision:failure')).toBe(1);
  });

  it('hält Pfad und Aufrufkennung lesbar, ohne einen Fund zu melden', () => {
    const { events } = loadSession(sitzung());
    const mitWerkzeug = events.filter((e) => e.tool !== undefined);
    expect(mitWerkzeug.filter((e) => e.tool?.use_id?.startsWith('toolu_') === true)).toHaveLength(
      10,
    );
    const funde = path.join(sitzung(), SESSION_FILES.redactions);
    expect(existsSync(funde) ? readFileSync(funde, 'utf8').trim() : '').toBe('');
  });
});
