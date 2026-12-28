/**
 * Tests der Zusammenfassung von Ereignissen zu Aktionen: Zuordnung über die
 * Kennung des Aufrufs und ohne sie, belegter Ausgang, ältere Akten.
 */

import { beforeEach, describe, expect, it } from 'vitest';

import {
  describeOutcome,
  isApprovalDenial,
  isApprovalRequest,
  isObservation,
  isUnenforcedBlock,
  summarizeActions,
  wasPrevented,
  type ActionRecord,
} from './action-outcomes.js';
import type { AuditEvent, EventType, JsonValue, RiskLevel } from './schema.js';
import { newEventId } from './ulid.js';

let takt = 0;

beforeEach(() => {
  takt = 0;
});

interface Angaben {
  agent?: string;
  werkzeug?: string;
  eingabe?: JsonValue;
  kennung?: string;
  zeit?: string;
  stufe?: RiskLevel;
  score?: number;
  signale?: string[];
  policy?: AuditEvent['policy'];
}

function ereignis(typ: EventType, a: Angaben = {}): AuditEvent {
  takt += 1;
  return {
    schema_version: '0.1.0',
    event_id: newEventId(),
    event_type: typ,
    agent: { name: a.agent ?? 'claude-code', version: '1', model: 'm' },
    session: { session_id: 's', cwd: '/p' },
    time: {
      observed_at: a.zeit ?? `2026-07-05T12:00:00.${String(takt).padStart(3, '0')}Z`,
    },
    ...(a.werkzeug !== undefined
      ? {
          tool: {
            name: a.werkzeug,
            input_redacted: a.eingabe ?? {},
            response_redacted: {},
            ...(a.kennung !== undefined ? { use_id: a.kennung } : {}),
          },
        }
      : {}),
    ...(a.policy !== undefined ? { policy: a.policy } : {}),
    risk: { score: a.score ?? 0, level: a.stufe ?? 'none', signals: a.signale ?? [] },
    explanation: { summary: 'x', basis: [] },
    integrity: { prev_event_hash: 'sha256:0', event_hash: 'sha256:0' },
  };
}

const bash = (befehl: string, mehr: Angaben = {}): Angaben => ({
  werkzeug: 'Bash',
  eingabe: { command: befehl },
  ...mehr,
});

function entscheidung(
  zu: AuditEvent,
  action: 'allow' | 'flag' | 'ask' | 'block',
  enforced: boolean,
): AuditEvent {
  return ereignis('policy.decision', {
    zeit: zu.time.observed_at,
    agent: zu.agent.name,
    policy: { action, enforced, event_ref: zu.event_id },
  });
}

function einzige(aktionen: ActionRecord[]): ActionRecord {
  expect(aktionen).toHaveLength(1);
  return aktionen[0] as ActionRecord;
}

describe('summarizeActions: ein Aufruf ist eine Aktion', () => {
  it('verbindet Planung, Prüfung und Ergebnis über die Kennung', () => {
    const vor = ereignis('tool.pre', bash('ls', { kennung: 'a' }));
    const nach = ereignis('tool.post', bash('ls', { kennung: 'a' }));
    const aktion = einzige(summarizeActions([vor, entscheidung(vor, 'allow', false), nach]));
    expect(aktion.outcome).toBe('executed');
    expect(aktion.events).toHaveLength(3);
    expect(aktion.event).toBe(nach);
    expect(aktion.decision).toEqual({ action: 'allow', enforced: false });
    expect(describeOutcome(aktion)).toBe('ausgeführt');
  });

  it('hält gleichzeitige gleiche Aufrufe über ihre Kennungen auseinander', () => {
    const a = ereignis('tool.pre', bash('ls', { kennung: 'a' }));
    const b = ereignis('tool.pre', bash('ls', { kennung: 'b' }));
    const [erste, zweite] = summarizeActions([
      a,
      b,
      ereignis('tool.error', bash('ls', { kennung: 'a' })),
    ]);
    expect(erste?.outcome).toBe('failed');
    expect(zweite?.outcome).toBe('unknown');
  });

  it('ordnet ohne Kennung nach Werkzeug und Eingabe zu, auch bei anderer Schlüsselfolge', () => {
    const aktionen = summarizeActions([
      ereignis('tool.pre', { werkzeug: 'Edit', eingabe: { file_path: 'a', neu: 'x' } }),
      ereignis('tool.pre', { werkzeug: 'Edit', eingabe: { file_path: 'b', neu: 'x' } }),
      ereignis('tool.post', { werkzeug: 'Edit', eingabe: { neu: 'x', file_path: 'a' } }),
    ]);
    expect(aktionen.map((a) => a.outcome)).toEqual(['executed', 'unknown']);
  });

  it('nimmt bei gleicher Eingabe die jüngste offene Aktion', () => {
    const gesperrt = ereignis('tool.pre', bash('rm x'));
    const aktionen = summarizeActions([
      gesperrt,
      entscheidung(gesperrt, 'block', true),
      ereignis('tool.pre', bash('rm x')),
      ereignis('tool.post', bash('rm x')),
    ]);
    expect(aktionen.map((a) => a.outcome)).toEqual(['blocked', 'executed']);
  });

  it('hängt ein Ergebnis mit fremder Kennung nicht an eine andere Aktion', () => {
    const aktionen = summarizeActions([
      ereignis('tool.pre', bash('ls', { kennung: 'a' })),
      ereignis('tool.post', bash('ls', { kennung: 'z' })),
    ]);
    expect(aktionen.map((a) => a.outcome)).toEqual(['unknown', 'executed']);
  });

  it('ordnet ein Ergebnis ohne Eingabe nur zu, wenn es eindeutig ist', () => {
    const vor = (befehl: string): AuditEvent => ereignis('tool.pre', bash(befehl));
    const ergebnis = ereignis('tool.post', { werkzeug: 'Bash' });
    expect(einzige(summarizeActions([vor('ls'), ergebnis])).outcome).toBe('executed');
    expect(summarizeActions([vor('ls'), vor('pwd'), ergebnis]).map((a) => a.outcome)).toEqual([
      'unknown',
      'unknown',
      'executed',
    ]);
  });

  it('schiebt ein Ergebnis mit abweichender Eingabe keiner anderen Aktion unter', () => {
    const aktionen = summarizeActions([
      ereignis('tool.pre', bash('ls')),
      ereignis('tool.post', bash('pwd')),
    ]);
    expect(aktionen.map((a) => a.outcome)).toEqual(['unknown', 'executed']);
  });

  it('zählt ein Ergebnis ohne aufgezeichnete Planung als eigene Aktion', () => {
    expect(einzige(summarizeActions([ereignis('tool.post', bash('ls'))])).outcome).toBe('executed');
  });

  it('nennt die höchste Bewertung und alle Signale', () => {
    const vor = ereignis('tool.pre', bash('x', { stufe: 'medium', score: 5, signale: ['a', 'c'] }));
    const nach = ereignis('tool.post', bash('x', { stufe: 'high', score: 7, signale: ['b', 'a'] }));
    expect(einzige(summarizeActions([vor, nach])).risk).toEqual({
      score: 7,
      level: 'high',
      signals: ['b', 'a', 'c'],
    });
  });

  it('lässt gewöhnliche Ereignisse aus und zeigt auffällige als eigenen Eintrag', () => {
    const aktionen = summarizeActions([
      ereignis('session.start'),
      ereignis('prompt.user'),
      ereignis('redaction.applied', { stufe: 'low' }),
      ereignis('subagent.start', { stufe: 'high', signale: ['s'] }),
    ]);
    const aktion = einzige(aktionen);
    expect(isObservation(aktion)).toBe(true);
    expect(describeOutcome(aktion)).toBe('von AuditWall festgestellt');
  });
});

describe('summarizeActions: Freigaben', () => {
  it('belegt eine Freigabe durch die anschließende Ausführung', () => {
    const aktion = einzige(
      summarizeActions([
        ereignis('tool.pre', bash('git push', { kennung: 'a' })),
        ereignis('approval.requested', bash('git push')),
        ereignis('tool.post', bash('git push', { kennung: 'a' })),
      ]),
    );
    expect(aktion.approval).toBe('requested');
    expect(describeOutcome(aktion)).toBe('nach Rückfrage ausgeführt');
  });

  it('behauptet ohne Ergebnis keine Ablehnung', () => {
    const aktion = einzige(
      summarizeActions([
        ereignis('tool.pre', bash('git push', { kennung: 'a' })),
        ereignis('approval.requested', bash('git push')),
      ]),
    );
    expect(aktion.outcome).toBe('unknown');
    expect(wasPrevented(aktion)).toBe(false);
    expect(describeOutcome(aktion)).toBe('Freigabe angefragt, kein Ergebnis aufgezeichnet');
  });

  it('erkennt eine gemeldete Ablehnung', () => {
    const aktion = einzige(
      summarizeActions([
        ereignis('tool.pre', bash('x', { kennung: 'a' })),
        ereignis('approval.blocked', bash('x', { kennung: 'a' })),
      ]),
    );
    expect(aktion.outcome).toBe('denied');
    expect(wasPrevented(aktion)).toBe(true);
    expect(describeOutcome(aktion)).toBe('abgelehnt, nicht ausgeführt');
  });

  it('nennt eine erteilte Freigabe ohne Ergebnis beim Namen', () => {
    const aktion = einzige(summarizeActions([ereignis('approval.granted', bash('x'))]));
    expect(aktion.approval).toBe('granted');
    expect(describeOutcome(aktion)).toBe('freigegeben, kein Ergebnis aufgezeichnet');
  });

  it('eine spätere Bitte überschreibt eine erteilte Freigabe nicht', () => {
    const aktion = einzige(
      summarizeActions([
        ereignis('approval.granted', bash('x')),
        ereignis('approval.requested', bash('x')),
      ]),
    );
    expect(aktion.approval).toBe('granted');
  });
});

describe('summarizeActions: Entscheidungen der Regeln', () => {
  it('eine übergebene Sperre ohne Ergebnis ist eine Sperre', () => {
    const vor = ereignis('tool.pre', bash('rm -r /'));
    const aktion = einzige(summarizeActions([vor, entscheidung(vor, 'block', true)]));
    expect(aktion.outcome).toBe('blocked');
    expect(isUnenforcedBlock(aktion)).toBe(false);
    expect(describeOutcome(aktion)).toBe('von AuditWall gesperrt, nicht ausgeführt');
  });

  it('eine Sperrregel ohne Bindung ist keine Sperre', () => {
    const vor = ereignis('tool.pre', bash('rm -r /', { agent: 'codex' }));
    const offen = einzige(summarizeActions([vor, entscheidung(vor, 'block', false)]));
    expect(offen.outcome).toBe('unknown');
    expect(isUnenforcedBlock(offen)).toBe(true);
    expect(describeOutcome(offen)).toContain('griff ohne Wirkung');

    const nach = ereignis('tool.post', bash('rm -r /', { agent: 'codex' }));
    const lief = einzige(summarizeActions([vor, entscheidung(vor, 'block', false), nach]));
    expect(describeOutcome(lief)).toBe('trotz Sperrregel ausgeführt');
    expect(wasPrevented(lief)).toBe(false);
  });

  it('eine Ablehnung zählt nicht als wirkungslose Sperrregel', () => {
    const vor = ereignis('tool.pre', bash('x', { agent: 'eigenes-werkzeug' }));
    const nein = ereignis('approval.blocked', bash('x', { agent: 'eigenes-werkzeug' }));
    const aktion = einzige(summarizeActions([vor, entscheidung(vor, 'block', false), nein]));
    expect(aktion.outcome).toBe('denied');
    expect(isUnenforcedBlock(aktion)).toBe(false);
  });

  it('sagt es, wenn der Agent eine übergebene Sperre missachtet hat', () => {
    const vor = ereignis('tool.pre', bash('x', { kennung: 'a' }));
    const nach = ereignis('tool.error', bash('x', { kennung: 'a' }));
    const aktion = einzige(summarizeActions([vor, entscheidung(vor, 'block', true), nach]));
    expect(isUnenforcedBlock(aktion)).toBe(true);
    expect(describeOutcome(aktion)).toBe('trotz Sperrregel ausgeführt, mit Fehler beendet');
  });

  it('eine übergebene Rückfrage zählt als Bitte um Freigabe, eine nicht bindende nicht', () => {
    const vor = ereignis('tool.pre', bash('x'));
    expect(einzige(summarizeActions([vor, entscheidung(vor, 'ask', true)])).approval).toBe(
      'requested',
    );
    expect(einzige(summarizeActions([vor, entscheidung(vor, 'ask', false)])).approval).toBe('none');
  });

  it('eine Prüfung nach der Ausführung ändert den Ausgang nicht', () => {
    const vor = ereignis('tool.pre', bash('x', { kennung: 'a' }));
    const nach = ereignis('tool.post', bash('x', { kennung: 'a' }));
    const aktion = einzige(
      summarizeActions([
        vor,
        entscheidung(vor, 'allow', false),
        nach,
        entscheidung(nach, 'block', false),
      ]),
    );
    expect(aktion.decision?.action).toBe('allow');
    expect(describeOutcome(aktion)).toBe('ausgeführt');
  });
});

describe('summarizeActions: ältere Akten', () => {
  const anfrage = (): AuditEvent => ereignis('approval.blocked', bash('git push'));

  it('liest approval.blocked ohne Kennung bei Claude Code als Bitte um Freigabe', () => {
    expect(isApprovalRequest(anfrage())).toBe(true);
    expect(isApprovalDenial(anfrage())).toBe(false);
    const aktion = einzige(
      summarizeActions([
        ereignis('tool.pre', bash('git push')),
        anfrage(),
        ereignis('tool.post', bash('git push')),
      ]),
    );
    expect(describeOutcome(aktion)).toBe('nach Rückfrage ausgeführt');
  });

  it('lässt eine Ablehnung anderer Quellen gelten', () => {
    const fremd = ereignis('approval.blocked', bash('x', { agent: 'eigenes-werkzeug' }));
    expect(isApprovalDenial(fremd)).toBe(true);
    expect(einzige(summarizeActions([fremd])).outcome).toBe('denied');
  });

  it('nimmt die Aktion der Entscheidung aus policy-decisions.jsonl', () => {
    const vor = ereignis('tool.pre', bash('rm -r /', { stufe: 'critical' }));
    const alt = ereignis('policy.decision', { zeit: vor.time.observed_at });
    const zeile = { event_id: vor.event_id, aktion: 'block' };
    expect(einzige(summarizeActions([vor, alt])).outcome).toBe('unknown');
    expect(einzige(summarizeActions([vor, alt], { policyDecisions: [zeile] })).outcome).toBe(
      'blocked',
    );
  });

  it('übergeht unbrauchbare Zeilen und hält Codex nie für durchgesetzt', () => {
    const vor = ereignis('tool.pre', bash('rm -r /', { agent: 'codex' }));
    const alt = ereignis('policy.decision', { zeit: vor.time.observed_at, agent: 'codex' });
    const zeilen = [
      null,
      'x',
      [],
      { aktion: 'block' },
      { event_id: vor.event_id, aktion: 'sprengen' },
      { event_id: vor.event_id, aktion: 'block' },
    ];
    const aktion = einzige(summarizeActions([vor, alt], { policyDecisions: zeilen }));
    expect(aktion.decision).toEqual({ action: 'block', enforced: false });
    expect(aktion.outcome).toBe('unknown');
  });

  it('eine Entscheidung ohne zugehöriges Ereignis bleibt ein eigener Eintrag', () => {
    const aktion = einzige(summarizeActions([ereignis('policy.decision', { stufe: 'high' })]));
    expect(aktion.decision).toBeNull();
    expect(aktion.outcome).toBe('unknown');
  });
});

describe('summarizeActions: viele Ereignisse', () => {
  it('bleibt auch bei tausenden gleichen offenen Aufrufen linear', () => {
    const events: AuditEvent[] = [];
    for (let i = 0; i < 20_000; i += 1) {
      events.push(ereignis('tool.pre', bash('ls', { zeit: '2026-07-05T12:00:00.000Z' })));
    }
    for (let i = 0; i < 20_000; i += 1) {
      events.push(ereignis('tool.post', bash('ls', { zeit: '2026-07-05T12:00:01.000Z' })));
    }
    const vorher = process.cpuUsage().user;
    const aktionen = summarizeActions(events);
    expect((process.cpuUsage().user - vorher) / 1000).toBeLessThan(3000);
    expect(aktionen).toHaveLength(20_000);
    expect(aktionen.every((a) => a.outcome === 'executed')).toBe(true);
  });
});
