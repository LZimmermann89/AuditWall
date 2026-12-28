/**
 * Tests des reinen hash-basierten Routings (ohne DOM).
 */

import { describe, expect, it } from 'vitest';

import { buildHash, istRouteName, parseHash } from './router.js';

describe('parseHash', () => {
  it('fällt bei leerem Hash auf die Session-Liste zurück', () => {
    expect(parseHash('')).toEqual({ name: 'sessions', params: [] });
    expect(parseHash('#/')).toEqual({ name: 'sessions', params: [] });
  });

  it('erkennt einen View-Namen', () => {
    expect(parseHash('#/beleg')).toEqual({ name: 'beleg', params: [] });
  });

  it('liest Positionsparameter (dekodiert)', () => {
    expect(parseHash('#/timeline/sess%2F1')).toEqual({ name: 'timeline', params: ['sess/1'] });
  });

  it('fällt bei unbekanntem Namen auf die Session-Liste zurück', () => {
    expect(parseHash('#/gibt-es-nicht')).toEqual({ name: 'sessions', params: [] });
  });
});

describe('buildHash', () => {
  it('baut einen Hash-Pfad mit kodierten Parametern', () => {
    expect(buildHash('timeline', 'sess/1')).toBe('#/timeline/sess%2F1');
    expect(buildHash('beleg')).toBe('#/beleg');
  });

  it('ist invers zu parseHash', () => {
    const hash = buildHash('event', 'ref-1', 'evt_123');
    expect(parseHash(hash)).toEqual({ name: 'event', params: ['ref-1', 'evt_123'] });
  });
});

describe('istRouteName', () => {
  it('erkennt gültige und ungültige Namen', () => {
    expect(istRouteName('policy')).toBe(true);
    expect(istRouteName('unsinn')).toBe(false);
  });
});
