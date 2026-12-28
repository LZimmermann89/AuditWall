/**
 * Tests der reinen Timeline-Filter-/Hervorhebungs-Helfer (ohne DOM): Filter nach
 * Typ und Mindestrisiko, Hervorhebung riskanter/geblockter Aktionen, Typliste
 * und Risikoverteilung.
 */

import { describe, expect, it } from 'vitest';

import type { EventItem, RiskLevel } from '../shared/types.js';
import {
  ereignisTypen,
  filterEvents,
  istGeblockt,
  istHervorgehoben,
  KEIN_FILTER,
  risikoRang,
  risikoVerteilung,
} from './timeline.js';

function baueEvent(overrides: Partial<EventItem> = {}): EventItem {
  return {
    eventId: 'e',
    eventType: 'tool.post',
    observedAt: '2026-07-05T10:00:00.000Z',
    riskLevel: 'low',
    riskScore: 1,
    riskSignals: [],
    summary: 'Zusammenfassung',
    actionOutcome: null,
    actionPrevented: false,
    basis: [],
    toolName: 'Bash',
    toolInput: null,
    toolOutput: null,
    reasoning: null,
    eventHash: null,
    diffRef: null,
    fileChanges: null,
    json: '{}',
    ...overrides,
  };
}

describe('risikoRang', () => {
  it('ordnet die Stufen aufsteigend', () => {
    const stufen: RiskLevel[] = ['none', 'low', 'medium', 'high', 'critical'];
    expect(stufen.map(risikoRang)).toEqual([0, 1, 2, 3, 4]);
  });
});

describe('istHervorgehoben / istGeblockt', () => {
  it('hebt auffällige Regelprüfungen und hohes/kritisches Risiko hervor', () => {
    expect(istHervorgehoben(baueEvent({ eventType: 'policy.decision', riskLevel: 'low' }))).toBe(
      true,
    );
    expect(istHervorgehoben(baueEvent({ eventType: 'policy.decision', riskLevel: 'none' }))).toBe(
      false,
    );
    expect(istHervorgehoben(baueEvent({ riskLevel: 'high' }))).toBe(true);
    expect(istHervorgehoben(baueEvent({ riskLevel: 'critical' }))).toBe(true);
    expect(istHervorgehoben(baueEvent({ riskLevel: 'low' }))).toBe(false);
  });

  it('markiert nur, was nachweislich nicht ausgeführt wurde', () => {
    expect(istGeblockt(baueEvent({ eventType: 'tool.pre', actionPrevented: true }))).toBe(true);
    expect(istGeblockt(baueEvent({ eventType: 'approval.requested' }))).toBe(false);
  });
});

describe('filterEvents', () => {
  const events = [
    baueEvent({ eventId: '1', eventType: 'tool.post', riskLevel: 'low' }),
    baueEvent({ eventId: '2', eventType: 'policy.decision', riskLevel: 'high' }),
    baueEvent({ eventId: '3', eventType: 'tool.post', riskLevel: 'critical' }),
  ];

  it('gibt ohne Filter alle Ereignisse zurück (Reihenfolge erhalten)', () => {
    expect(filterEvents(events, KEIN_FILTER).map((e) => e.eventId)).toEqual(['1', '2', '3']);
  });

  it('filtert exakt nach Ereignistyp', () => {
    expect(
      filterEvents(events, { typ: 'tool.post', minRisiko: null }).map((e) => e.eventId),
    ).toEqual(['1', '3']);
  });

  it('filtert nach Mindestrisiko (>=)', () => {
    expect(filterEvents(events, { typ: null, minRisiko: 'high' }).map((e) => e.eventId)).toEqual([
      '2',
      '3',
    ]);
  });

  it('kombiniert Typ- und Risikofilter', () => {
    expect(
      filterEvents(events, { typ: 'tool.post', minRisiko: 'high' }).map((e) => e.eventId),
    ).toEqual(['3']);
  });
});

describe('ereignisTypen / risikoVerteilung', () => {
  it('liefert distinkte, sortierte Ereignistypen', () => {
    const events = [
      baueEvent({ eventType: 'tool.post' }),
      baueEvent({ eventType: 'policy.decision' }),
      baueEvent({ eventType: 'tool.post' }),
    ];
    expect(ereignisTypen(events)).toEqual(['policy.decision', 'tool.post']);
  });

  it('zählt die Ereignisse je Risikostufe', () => {
    const events = [
      baueEvent({ riskLevel: 'low' }),
      baueEvent({ riskLevel: 'low' }),
      baueEvent({ riskLevel: 'critical' }),
    ];
    expect(risikoVerteilung(events)).toEqual({
      none: 0,
      low: 2,
      medium: 0,
      high: 0,
      critical: 1,
    });
  });
});
