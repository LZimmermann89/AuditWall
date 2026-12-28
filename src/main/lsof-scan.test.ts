/**
 * Headless-Tests (Teil von `npm run verify`) der reinen lsof-Auswertung. Sie
 * belegen die Verstoß-Logik des Kein-Port-Nachweises OHNE Electron/Display: der
 * eigentliche Laufzeitlauf gegen die gebaute App (App starten, Prozessbaum via
 * `lsof` prüfen) liegt im Skript `scripts/app-runtime-noport.mjs` (npm-Skript
 * `app:test:runtime`, NICHT in `verify`); fehlt ein Display,
 * meldet dieser Lauf sichtbar „übersprungen". Hier wird die Entscheidung
 * „sauber vs. Verstoß" an echten lsof-Ausgabemustern (macOS/darwin, `lsof -nP`)
 * geprüft.
 */

import { describe, expect, it } from 'vitest';

import {
  extrahiereHost,
  extrahierePort,
  findeNetzwerkverstoesse,
  istLoopbackHost,
  parseLsof,
} from './lsof-scan.js';

/** Kopfzeile wie von `lsof -nP` ausgegeben. */
const KOPF = 'COMMAND     PID  USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME';

describe('extrahiereHost', () => {
  it('trennt den Port von IPv4-Adressen ab', () => {
    expect(extrahiereHost('127.0.0.1:8080')).toBe('127.0.0.1');
    expect(extrahiereHost('93.184.216.34:443')).toBe('93.184.216.34');
    expect(extrahiereHost('*:*')).toBe('*');
  });

  it('liest IPv6-Hosts in eckigen Klammern korrekt', () => {
    expect(extrahiereHost('[::1]:443')).toBe('::1');
    expect(extrahiereHost('[2001:db8::5]:443')).toBe('2001:db8::5');
  });
});

describe('extrahierePort', () => {
  it('trennt den Port von IPv4-/IPv6-Adressen ab', () => {
    expect(extrahierePort('127.0.0.1:8080')).toBe('8080');
    expect(extrahierePort('[::1]:443')).toBe('443');
    expect(extrahierePort('[2001:db8::5]:443')).toBe('443');
    expect(extrahierePort('0.0.0.0:1900')).toBe('1900');
  });

  it('liefert „*" für „*:*" und einen Leerstring ohne Port', () => {
    expect(extrahierePort('*:*')).toBe('*');
    expect(extrahierePort('*:5353')).toBe('5353');
    expect(extrahierePort('')).toBe('');
  });
});

describe('istLoopbackHost', () => {
  it('erkennt Loopback/lokale Adressen', () => {
    for (const h of ['127.0.0.1', '127.5.6.7', '::1', 'localhost', '0.0.0.0', '::']) {
      expect(istLoopbackHost(h)).toBe(true);
    }
    expect(istLoopbackHost('::ffff:127.0.0.1')).toBe(true);
    expect(istLoopbackHost('')).toBe(true);
  });

  it('erkennt Nicht-Loopback-Adressen und „*"', () => {
    for (const h of ['93.184.216.34', '10.0.0.5', '192.168.1.20', '2001:db8::5', '*']) {
      expect(istLoopbackHost(h)).toBe(false);
    }
  });
});

describe('parseLsof', () => {
  it('überspringt Datei-/Unix-Socket-/Pipe-Zeilen (kein Inet)', () => {
    const text = [
      KOPF,
      'Electron  501 user  cwd   DIR   1,4      1024   12 /Users/user',
      'Electron  501 user  txt   REG   1,4   2000000   99 /Applications/App',
      'Electron  501 user   20u  unix 0xabcd     0t0      ->0x1234',
      'Electron  501 user   21   PIPE 0xdead   16384      ->0xbeef',
    ].join('\n');
    expect(parseLsof(text)).toEqual([]);
  });

  it('parst einen lauschenden TCP-Socket samt Zustand', () => {
    const text = [
      KOPF,
      'Electron  501 user   30u  IPv4 0x111      0t0  TCP 127.0.0.1:52001 (LISTEN)',
    ].join('\n');
    const [s] = parseLsof(text);
    expect(s?.typ).toBe('IPv4');
    expect(s?.protokoll).toBe('TCP');
    expect(s?.lokal).toBe('127.0.0.1:52001');
    expect(s?.fremd).toBeNull();
    expect(s?.zustand).toBe('LISTEN');
  });

  it('parst eine ausgehende Verbindung mit lokaler und Fremdadresse', () => {
    const text = [
      KOPF,
      'Electron  501 user   40u  IPv4 0x222      0t0  TCP 192.168.1.5:51000->93.184.216.34:443 (ESTABLISHED)',
    ].join('\n');
    const [s] = parseLsof(text);
    expect(s?.lokal).toBe('192.168.1.5:51000');
    expect(s?.fremd).toBe('93.184.216.34:443');
    expect(s?.zustand).toBe('ESTABLISHED');
  });
});

describe('findeNetzwerkverstoesse', () => {
  it('bewertet eine reine Datei-/Unix-Ausgabe als sauber (kein Port)', () => {
    const text = [
      KOPF,
      'Electron  501 user  cwd   DIR   1,4      1024   12 /Users/user',
      'Electron  501 user   20u  unix 0xabcd     0t0      ->0x1234',
    ].join('\n');
    const befund = findeNetzwerkverstoesse(text);
    expect(befund.sauber).toBe(true);
    expect(befund.listen).toEqual([]);
    expect(befund.ausgehend).toEqual([]);
  });

  it('wertet JEDEN lauschenden Socket als Verstoß, auch auf Loopback', () => {
    const text = [
      KOPF,
      'Electron  501 user   30u  IPv4 0x111      0t0  TCP 127.0.0.1:52001 (LISTEN)',
      'Electron  733 user   31u  IPv6 0x112      0t0  TCP [::1]:52002 (LISTEN)',
    ].join('\n');
    const befund = findeNetzwerkverstoesse(text);
    expect(befund.sauber).toBe(false);
    expect(befund.listen).toHaveLength(2);
  });

  it('wertet eine ausgehende Nicht-Loopback-Verbindung als Verstoß', () => {
    const text = [
      KOPF,
      'Electron  501 user   40u  IPv4 0x222      0t0  TCP 192.168.1.5:51000->93.184.216.34:443 (ESTABLISHED)',
    ].join('\n');
    const befund = findeNetzwerkverstoesse(text);
    expect(befund.sauber).toBe(false);
    expect(befund.ausgehend).toHaveLength(1);
  });

  it('ignoriert eine ESTABLISHED-Verbindung, deren Ziel Loopback ist', () => {
    const text = [
      KOPF,
      'Electron  501 user   41u  IPv4 0x333      0t0  TCP 127.0.0.1:51001->127.0.0.1:6000 (ESTABLISHED)',
    ].join('\n');
    const befund = findeNetzwerkverstoesse(text);
    expect(befund.sauber).toBe(true);
    expect(befund.ausgehend).toEqual([]);
  });

  it('ignoriert einen unverbundenen UDP-Socket (*:*)', () => {
    const text = [KOPF, 'Electron  501 user   50u  IPv4 0x444      0t0  UDP *:*'].join('\n');
    const befund = findeNetzwerkverstoesse(text);
    expect(befund.sauber).toBe(true);
    expect(befund.gebunden).toEqual([]);
  });

  it('wertet einen auf festen Port gebundenen UDP-Socket als Verstoß (mDNS *:5353)', () => {
    const text = [KOPF, 'Electron  501 user   50u  IPv4 0x444      0t0  UDP *:5353'].join('\n');
    const befund = findeNetzwerkverstoesse(text);
    expect(befund.sauber).toBe(false);
    expect(befund.gebunden).toHaveLength(1);
    expect(befund.listen).toEqual([]);
    expect(befund.ausgehend).toEqual([]);
  });

  it('wertet einen gebundenen UDP-Socket auf 0.0.0.0 als Verstoß (SSDP 1900)', () => {
    const text = [KOPF, 'Electron  733 user   51u  IPv4 0x555      0t0  UDP 0.0.0.0:1900'].join(
      '\n',
    );
    const befund = findeNetzwerkverstoesse(text);
    expect(befund.sauber).toBe(false);
    expect(befund.gebunden).toHaveLength(1);
  });

  it('wertet einen gebundenen IPv6-UDP-Socket auf festen Port als Verstoß', () => {
    const text = [KOPF, 'Electron  733 user   52u  IPv6 0x556      0t0  UDP [::]:5353'].join('\n');
    const befund = findeNetzwerkverstoesse(text);
    expect(befund.sauber).toBe(false);
    expect(befund.gebunden).toHaveLength(1);
  });

  it('ist bei leerer Ausgabe sauber', () => {
    expect(findeNetzwerkverstoesse('').sauber).toBe(true);
    expect(findeNetzwerkverstoesse(KOPF).sauber).toBe(true);
  });
});
