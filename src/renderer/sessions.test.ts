/**
 * Tests der reinen Session-Aggregation (ohne DOM): Gruppierung nach Workspace,
 * Sortierung nach Aktualität, Zählung mehrerer gleichzeitig laufender Sessions
 * und die Barrierefreiheits-Beschriftungen.
 */

import { describe, expect, it } from 'vitest';

import type { SessionListItem } from '../shared/types.js';
import {
  gruppiereSessions,
  istLaufend,
  liveStatusLabel,
  sessionAriaLabel,
  zaehleLaufende,
} from './sessions.js';

function baueItem(overrides: Partial<SessionListItem> = {}): SessionListItem {
  return {
    ref: 's',
    sessionId: 's',
    workspace: 'default',
    date: '2026-07-05',
    folderName: 'ordner',
    agentName: 'claude-code',
    agentModel: 'claude-sonnet',
    eventCount: 0,
    chainValid: true,
    finalized: false,
    startedAt: '2026-07-05T10:00:00.000Z',
    maxRiskLevel: 'none',
    manifestOk: true,
    setztFort: null,
    ...overrides,
  };
}

describe('istLaufend / zaehleLaufende', () => {
  it('zählt mehrere gleichzeitig laufende Sessions', () => {
    const items = [
      baueItem({ ref: 'a', finalized: false }),
      baueItem({ ref: 'b', finalized: false }),
      baueItem({ ref: 'c', finalized: true }),
    ];
    expect(items.map(istLaufend)).toEqual([true, true, false]);
    expect(zaehleLaufende(items)).toBe(2);
  });
});

describe('gruppiereSessions', () => {
  it('gruppiert nach Workspace und sortiert Sessions neueste zuerst', () => {
    const items = [
      baueItem({ ref: 'alt', workspace: 'w1', startedAt: '2026-07-05T09:00:00.000Z' }),
      baueItem({ ref: 'neu', workspace: 'w1', startedAt: '2026-07-05T11:00:00.000Z' }),
    ];
    const gruppen = gruppiereSessions(items);
    expect(gruppen).toHaveLength(1);
    expect(gruppen[0]?.sessions.map((s) => s.ref)).toEqual(['neu', 'alt']);
  });

  it('sortiert Gruppen nach jüngster Aktivität (neueste Gruppe oben)', () => {
    const items = [
      baueItem({ ref: 'x', workspace: 'aelter', startedAt: '2026-07-05T08:00:00.000Z' }),
      baueItem({ ref: 'y', workspace: 'juenger', startedAt: '2026-07-05T20:00:00.000Z' }),
    ];
    const gruppen = gruppiereSessions(items);
    expect(gruppen.map((g) => g.workspace)).toEqual(['juenger', 'aelter']);
  });

  it('meldet die Anzahl laufender Sessions je Gruppe', () => {
    const items = [
      baueItem({ ref: 'a', workspace: 'w', finalized: false }),
      baueItem({ ref: 'b', workspace: 'w', finalized: false }),
      baueItem({ ref: 'c', workspace: 'w', finalized: true }),
    ];
    const gruppen = gruppiereSessions(items);
    expect(gruppen[0]?.laufend).toBe(2);
    expect(gruppen[0]?.sessions).toHaveLength(3);
  });

  it('ist deterministisch bei gleicher Startzeit (Tie-Break über ref)', () => {
    const items = [
      baueItem({ ref: 'b', workspace: 'w', startedAt: '2026-07-05T10:00:00.000Z' }),
      baueItem({ ref: 'a', workspace: 'w', startedAt: '2026-07-05T10:00:00.000Z' }),
    ];
    const gruppen = gruppiereSessions(items);
    expect(gruppen[0]?.sessions.map((s) => s.ref)).toEqual(['a', 'b']);
  });
});

describe('Barrierefreiheits-Beschriftungen', () => {
  it('liveStatusLabel ist ehrlich (läuft gerade / abgeschlossen)', () => {
    expect(liveStatusLabel(baueItem({ finalized: false }))).toBe('läuft gerade');
    expect(liveStatusLabel(baueItem({ finalized: true }))).toBe('abgeschlossen');
  });

  it('sessionAriaLabel fasst Agent, Status, Ereigniszahl und Risiko zusammen', () => {
    const label = sessionAriaLabel(
      baueItem({
        sessionId: 'sess1',
        agentName: 'claude-code',
        eventCount: 5,
        maxRiskLevel: 'high',
      }),
    );
    expect(label).toContain('sess1');
    expect(label).toContain('claude-code');
    expect(label).toContain('läuft gerade');
    expect(label).toContain('5 Ereignisse');
    expect(label).toContain('high');
  });

  it('sessionAriaLabel nutzt Singular bei genau einem Ereignis', () => {
    expect(sessionAriaLabel(baueItem({ eventCount: 1 }))).toContain('1 Ereignis,');
  });
});
