/**
 * Tests der reinen Policy-Editor-Helfer (ohne DOM): unveränderliche
 * Regel-Aktualisierung, Berechnung der minimalen policy.json-Überschreibungen
 * (nur Abweichungen vom Standard) und die Änderungsvorschau.
 */

import { describe, expect, it } from 'vitest';

import type { PolicyRuleView } from '../shared/types.js';
import {
  aktionLabel,
  aktualisiereRegel,
  baueGespeichertePolicy,
  baueStandardUeberschreibungen,
  istAktion,
  offeneAenderungen,
} from './policy.js';

function baueRegel(overrides: Partial<PolicyRuleView> = {}): PolicyRuleView {
  return {
    id: 'ask-git-push',
    kategorie: 'git',
    aktion: 'ask',
    beschreibung: 'git push',
    standard: true,
    standardAktion: 'ask',
    enabled: true,
    ...overrides,
  };
}

describe('istAktion / aktionLabel', () => {
  it('erkennt gültige Aktionen und liefert deutsche Labels', () => {
    expect(istAktion('block')).toBe(true);
    expect(istAktion('allow')).toBe(false);
    expect(aktionLabel('block')).toBe('blockieren');
    expect(aktionLabel('ask')).toBe('nachfragen');
    expect(aktionLabel('flag')).toBe('markieren');
  });
});

describe('aktualisiereRegel', () => {
  it('ändert nur die getroffene Regel und liefert eine neue Liste', () => {
    const rules = [baueRegel({ id: 'a' }), baueRegel({ id: 'b' })];
    const neu = aktualisiereRegel(rules, 'b', { enabled: false });
    expect(neu).not.toBe(rules);
    expect(neu.find((r) => r.id === 'a')?.enabled).toBe(true);
    expect(neu.find((r) => r.id === 'b')?.enabled).toBe(false);
  });
});

describe('baueStandardUeberschreibungen', () => {
  it('erzeugt keinen Eintrag für unveränderte Standardregeln', () => {
    expect(baueStandardUeberschreibungen([baueRegel()])).toEqual([]);
  });

  it('erzeugt enabled:false für deaktivierte Standardregeln', () => {
    expect(baueStandardUeberschreibungen([baueRegel({ enabled: false })])).toEqual([
      { id: 'ask-git-push', enabled: false },
    ]);
  });

  it('erzeugt eine Aktion-Überschreibung nur bei Abweichung vom Standard', () => {
    expect(baueStandardUeberschreibungen([baueRegel({ aktion: 'block' })])).toEqual([
      { id: 'ask-git-push', aktion: 'block' },
    ]);
  });

  it('ignoriert benutzerdefinierte Regeln (kein Standard)', () => {
    const custom = baueRegel({ id: 'custom-1', standard: false, standardAktion: null });
    expect(baueStandardUeberschreibungen([custom])).toEqual([]);
  });
});

describe('baueGespeichertePolicy', () => {
  it('baut eine minimale, gültige policy.json-Struktur', () => {
    const cfg = baueGespeichertePolicy([baueRegel({ enabled: false })]);
    expect(cfg.schema_version).toBe('0.1.0');
    expect(cfg.rules).toEqual([{ id: 'ask-git-push', enabled: false }]);
  });
});

describe('offeneAenderungen', () => {
  it('beschreibt Aktivierung/Deaktivierung und Aktionswechsel', () => {
    const original = [baueRegel()];
    const bearbeitet = [baueRegel({ enabled: false })];
    expect(offeneAenderungen(original, bearbeitet)).toEqual(['»ask-git-push« deaktivieren']);
    expect(offeneAenderungen([baueRegel()], [baueRegel({ aktion: 'block' })])).toEqual([
      '»ask-git-push«: nachfragen → blockieren',
    ]);
  });

  it('meldet keine Änderung, wenn nichts abweicht', () => {
    expect(offeneAenderungen([baueRegel()], [baueRegel()])).toEqual([]);
  });
});
