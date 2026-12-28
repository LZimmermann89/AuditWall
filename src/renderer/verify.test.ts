/**
 * Tests der reinen Verify-Render-Helfer (ohne DOM). Belegen, dass ein ungültiges
 * Prüfergebnis in der UI als „Hash-Kette ungültig" ausgewiesen wird und ein
 * gültiges als „Hash-Kette gültig".
 */

import { describe, expect, it } from 'vitest';

import type { SessionListItem, VerifyResult } from '../shared/types.js';
import {
  hashKettenKlasse,
  hashKettenLabel,
  sessionHashKettenAria,
  verifyBefund,
} from './verify.js';

function baueVerify(overrides: Partial<VerifyResult> = {}): VerifyResult {
  return {
    valid: true,
    eventCount: 4,
    brokenAtIndex: null,
    brokenEventId: null,
    reason: null,
    manifestChecked: true,
    manifestValid: true,
    manifestMismatches: [],
    ...overrides,
  };
}

function baueItem(overrides: Partial<SessionListItem> = {}): SessionListItem {
  return {
    ref: 's1',
    sessionId: 's1',
    workspace: 'w',
    date: '2026-07-05',
    folderName: 'f',
    agentName: 'claude-code',
    agentModel: 'claude-sonnet',
    eventCount: 4,
    chainValid: true,
    finalized: true,
    startedAt: '2026-07-05T14:32:10Z',
    maxRiskLevel: 'low',
    manifestOk: true,
    setztFort: null,
    ...overrides,
  };
}

describe('hashKettenLabel', () => {
  it('nutzt den festen Wortlaut', () => {
    expect(hashKettenLabel(true)).toBe('Hash-Kette gültig');
    expect(hashKettenLabel(false)).toBe('Hash-Kette ungültig');
  });
});

describe('verifyBefund', () => {
  it('weist ein gültiges Ergebnis ohne Begründungen aus', () => {
    const b = verifyBefund(baueVerify());
    expect(b.valide).toBe(true);
    expect(b.label).toBe('Hash-Kette gültig');
    expect(b.cssKlasse).toBe(hashKettenKlasse(true));
    expect(b.begruendungen).toEqual([]);
  });

  it('weist eine gebrochene Kette als „Hash-Kette ungültig" mit Grund aus', () => {
    const b = verifyBefund(
      baueVerify({
        valid: false,
        brokenAtIndex: 2,
        brokenEventId: 'e2',
        reason: 'event_hash stimmt nicht',
      }),
    );
    expect(b.valide).toBe(false);
    expect(b.label).toBe('Hash-Kette ungültig');
    expect(b.cssKlasse).toBe('status status--fehler');
    expect(b.begruendungen.join(' ')).toContain('event_hash stimmt nicht');
    expect(b.begruendungen.join(' ')).toContain('Ereignis-Index 2');
  });

  it('nennt abweichende Manifest-Datei-Hashes als eigenen Grund', () => {
    const b = verifyBefund(
      baueVerify({
        valid: false,
        manifestValid: false,
        manifestMismatches: ['events.jsonl', 'hash-chain.jsonl'],
      }),
    );
    expect(b.label).toBe('Hash-Kette ungültig');
    expect(b.begruendungen.some((z) => z.includes('events.jsonl'))).toBe(true);
  });
});

describe('sessionHashKettenAria', () => {
  it('formuliert den Zustand als vollen Satz', () => {
    expect(sessionHashKettenAria(baueItem({ chainValid: true }))).toBe('Hash-Kette gültig');
    expect(sessionHashKettenAria(baueItem({ chainValid: false }))).toBe('Hash-Kette ungültig');
  });

  it('meldet ein unlesbares Manifest ehrlich', () => {
    expect(sessionHashKettenAria(baueItem({ manifestOk: false }))).toContain('Manifest unlesbar');
  });
});
