/**
 * Tests der reinen Formatierungs-Helfer des Renderers (ohne DOM/Electron).
 */

import { describe, expect, it } from 'vitest';

import {
  eventTypLabel,
  formatZeit,
  jaNein,
  kettenStatus,
  risikoKlasse,
  risikoLabel,
  statusKlasse,
} from './format.js';

describe('risikoLabel', () => {
  it('übersetzt alle Stufen ins Deutsche', () => {
    expect(risikoLabel('none')).toBe('keins');
    expect(risikoLabel('low')).toBe('niedrig');
    expect(risikoLabel('medium')).toBe('mittel');
    expect(risikoLabel('high')).toBe('hoch');
    expect(risikoLabel('critical')).toBe('kritisch');
  });
});

describe('risikoKlasse', () => {
  it('bildet die CSS-Badge-Klasse', () => {
    expect(risikoKlasse('critical')).toBe('badge badge--risk-critical');
  });
});

describe('formatZeit', () => {
  it('formatiert einen ISO-UTC-Zeitstempel lesbar', () => {
    expect(formatZeit('2026-07-05T14:32:10.123Z')).toBe('2026-07-05 14:32:10 UTC');
  });

  it('gibt unvollständige Werte unverändert zurück', () => {
    expect(formatZeit('2026-07-05')).toBe('2026-07-05');
  });
});

describe('jaNein / kettenStatus / statusKlasse', () => {
  it('bildet boolesche Werte ab', () => {
    expect(jaNein(true)).toBe('ja');
    expect(jaNein(false)).toBe('nein');
    expect(kettenStatus(true)).toBe('gültig');
    expect(kettenStatus(false)).toBe('ungültig');
    expect(statusKlasse(true)).toBe('status status--ok');
    expect(statusKlasse(false)).toBe('status status--fehler');
  });
});

describe('eventTypLabel', () => {
  it('übersetzt bekannte Event-Typen', () => {
    expect(eventTypLabel('session.start')).toBe('Session-Start');
    expect(eventTypLabel('policy.decision')).toBe('Policy-Entscheidung');
  });

  it('gibt unbekannte Typen unverändert zurück', () => {
    expect(eventTypLabel('irgendwas.neu')).toBe('irgendwas.neu');
  });
});
