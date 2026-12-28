import { describe, expect, it } from 'vitest';

import { EVENT_ID_REGEX } from './schema.js';
import { newEventId, ulid } from './ulid.js';

const ULID_REGEX = /^[0-9A-HJKMNP-TV-Z]{26}$/;

describe('ulid', () => {
  it('kodiert den Zeitanteil deterministisch (Zeitstempel 0 → zehn Nullen)', () => {
    // Erster Aufruf im frischen Modulzustand dieses Testlaufs:
    const id = ulid(0);
    expect(id).toMatch(ULID_REGEX);
    expect(id.slice(0, 10)).toBe('0000000000');
  });

  it('erzeugt 26 Zeichen Crockford-Base32', () => {
    for (let i = 0; i < 100; i += 1) {
      expect(ulid()).toMatch(ULID_REGEX);
    }
  });

  it('ist innerhalb derselben Millisekunde strikt monoton', () => {
    const jetzt = Date.now();
    const ids = Array.from({ length: 2000 }, () => ulid(jetzt));
    for (let i = 1; i < ids.length; i += 1) {
      expect((ids[i] as string) > (ids[i - 1] as string), `Index ${i}`).toBe(true);
    }
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('bleibt monoton, wenn die Uhr rückwärts springt', () => {
    const spaet = Date.now() + 10_000;
    const a = ulid(spaet);
    const b = ulid(spaet - 5_000); // Uhr springt zurück
    const c = ulid(spaet - 9_000);
    expect(b > a).toBe(true);
    expect(c > b).toBe(true);
  });

  it('sortiert über Millisekunden hinweg nach Zeit', () => {
    const basis = Date.now() + 20_000;
    const a = ulid(basis);
    const b = ulid(basis + 1);
    expect(b > a).toBe(true);
  });

  it('lehnt Zeitstempel außerhalb von 48 Bit ab', () => {
    expect(() => ulid(2 ** 48)).toThrowError(/Zeitstempel/);
  });

  it('newEventId liefert evt_<ULID> und passt zum Schema-Muster', () => {
    const id = newEventId();
    expect(id.startsWith('evt_')).toBe(true);
    expect(id).toMatch(EVENT_ID_REGEX);
  });
});
