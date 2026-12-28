/**
 * Tests der electron-freien Sicherheitslogik: Navigations-Erlaubnisregel und die
 * Auflösung von `app://`-Anfragen (planeAppAnfrage). Insbesondere darf eine
 * fehlerhaft prozentkodierte URL KEINE ungefangene URIError-Rejection auslösen,
 * sondern fail-closed mit HTTP 400 antworten.
 */

import path from 'node:path';
import { describe, expect, it } from 'vitest';

import { istErlaubteNavigation, planeAppAnfrage } from './security.js';

const BUNDLE = path.resolve('/opt/app-dist');

describe('istErlaubteNavigation', () => {
  it('erlaubt nur den lokalen App-Ursprung', () => {
    expect(istErlaubteNavigation('app://bundle/index.html')).toBe(true);
    expect(istErlaubteNavigation('app://bundle/')).toBe(true);
    expect(istErlaubteNavigation('https://example.com')).toBe(false);
    expect(istErlaubteNavigation('file:///etc/passwd')).toBe(false);
  });
});

describe('planeAppAnfrage', () => {
  it('löst den Wurzelpfad auf index.html auf', () => {
    const plan = planeAppAnfrage('app://bundle/', BUNDLE);
    expect(plan).toEqual({
      art: 'datei',
      ziel: path.join(BUNDLE, 'index.html'),
      contentType: 'text/html; charset=utf-8',
    });
  });

  it('bestimmt den Content-Type nach Endung', () => {
    const plan = planeAppAnfrage('app://bundle/renderer.js', BUNDLE);
    expect(plan).toMatchObject({ art: 'datei', contentType: 'text/javascript; charset=utf-8' });
  });

  it('antwortet auf fehlerhafte Prozentkodierung mit 400 statt Ausnahme', () => {
    // decodeURIComponent('/%') wirft URIError — darf NICHT propagieren.
    expect(planeAppAnfrage('app://bundle/%', BUNDLE)).toEqual({ art: 'fehler', status: 400 });
    expect(planeAppAnfrage('app://bundle/%E0%A4', BUNDLE)).toEqual({ art: 'fehler', status: 400 });
  });

  it('weist prozentkodiertes ..-Traversal (%2f-Separator) aus dem Bundle mit 403 ab', () => {
    // %2f überlebt die URL-Normalisierung und dekodiert erst danach zu '/../..',
    // sodass der Containment-Check greifen muss (nicht die URL-Normalisierung).
    expect(planeAppAnfrage('app://bundle/%2e%2e%2f%2e%2e%2fetc%2fpasswd', BUNDLE)).toEqual({
      art: 'fehler',
      status: 403,
    });
  });

  it('weist einen fremden Host mit 404 ab', () => {
    expect(planeAppAnfrage('app://boese/index.html', BUNDLE)).toEqual({
      art: 'fehler',
      status: 404,
    });
  });
});
