import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { canonicalJson } from './canonical.js';
import {
  computeEventHash,
  genesisHash,
  verifyChain,
  EVENTS_FILE,
  HASH_CHAIN_FILE,
} from './hash-chain.js';
import { SessionStore } from './store.js';
import { makeEventInput } from './testing/fixtures.js';

let tmpRoot: string;
let sessionDir: string;

/** Legt eine Session mit `anzahl` Events an und liefert den Session-Ordner. */
function baueSession(anzahl: number): string {
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
    sessionId: 'abc123',
    cwd: '/tmp/projekt',
    root: tmpRoot,
    startedAt: new Date('2026-07-05T14:32:10Z'),
  });
  for (let i = 0; i < anzahl; i += 1) {
    store.appendEvent(
      makeEventInput({
        event_type: i === 0 ? 'session.start' : 'tool.post',
        time: { observed_at: `2026-07-05T14:32:${String(10 + i).padStart(2, '0')}Z` },
      }),
    );
  }
  return store.sessionDir;
}

function liesZeilen(datei: string): string[] {
  return readFileSync(path.join(sessionDir, datei), 'utf8')
    .split('\n')
    .filter((zeile) => zeile.trim() !== '');
}

function schreibeZeilen(datei: string, zeilen: string[]): void {
  writeFileSync(path.join(sessionDir, datei), zeilen.map((zeile) => `${zeile}\n`).join(''), 'utf8');
}

beforeEach(() => {
  tmpRoot = mkdtempSync(path.join(os.tmpdir(), 'auditwall-chain-'));
  sessionDir = baueSession(4);
});

afterEach(() => {
  rmSync(tmpRoot, { recursive: true, force: true });
});

describe('genesisHash / computeEventHash', () => {
  it('bildet den Genesis-Hash aus "auditwall-genesis:" + session_id', () => {
    const erwartet = `sha256:${createHash('sha256').update('auditwall-genesis:abc123', 'utf8').digest('hex')}`;
    expect(genesisHash('abc123')).toBe(erwartet);
    expect(genesisHash('andere-id')).not.toBe(erwartet);
  });

  it('bildet event_hash aus prev + "\\n" + kanonischem Event', () => {
    const event = { a: 1, b: 'zwei' };
    const prev = genesisHash('abc123');
    const erwartet = `sha256:${createHash('sha256')
      .update(`${prev}\n${canonicalJson(event)}`, 'utf8')
      .digest('hex')}`;
    expect(computeEventHash(prev, event)).toBe(erwartet);
    // Schlüsselreihenfolge der Eingabe darf keine Rolle spielen:
    expect(computeEventHash(prev, { b: 'zwei', a: 1 })).toBe(erwartet);
  });
});

describe('verifyChain: Ende-zu-Ende', () => {
  it('bestätigt eine unveränderte Kette', () => {
    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis).toEqual({ valid: true, eventCount: 4 });
  });

  it('verkettet Events korrekt: prev des Folge-Events = hash des Vorgängers', () => {
    const events = liesZeilen(EVENTS_FILE).map(
      (zeile) => JSON.parse(zeile) as Record<string, unknown>,
    );
    const kette = liesZeilen(HASH_CHAIN_FILE).map(
      (zeile) => JSON.parse(zeile) as Record<string, unknown>,
    );
    expect(events).toHaveLength(4);
    expect(kette).toHaveLength(4);
    const integrity0 = (events[0] as { integrity: { prev_event_hash: string } }).integrity;
    expect(integrity0.prev_event_hash).toBe(genesisHash('abc123'));
    for (let i = 1; i < 4; i += 1) {
      const vorher = (events[i - 1] as { integrity: { event_hash: string } }).integrity.event_hash;
      const jetzt = (events[i] as { integrity: { prev_event_hash: string } }).integrity
        .prev_event_hash;
      expect(jetzt).toBe(vorher);
    }
  });

  it('eine leere Session (0 Events) ist gültig', () => {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId: 'leer99',
      root: tmpRoot,
    });
    expect(verifyChain(store.sessionDir)).toEqual({ valid: true, eventCount: 0 });
  });

  it('meldet fehlende Dateien', () => {
    const leererOrdner = path.join(tmpRoot, 'kein-session-ordner');
    mkdirSync(leererOrdner, { recursive: true });
    const ohneEvents = verifyChain(leererOrdner);
    expect(ohneEvents.valid).toBe(false);
    expect(ohneEvents.reason).toContain('events.jsonl');
  });
});

describe('verifyChain: Manipulationstests', () => {
  it('erkennt eine nachträglich geänderte Zeile an exakt der richtigen Stelle', () => {
    const zeilen = liesZeilen(EVENTS_FILE);
    const event = JSON.parse(zeilen[2] as string) as {
      event_id: string;
      tool: { input_redacted: { command: string } };
    };
    event.tool.input_redacted.command = 'rm -rf /'; // Inhalt fälschen, Hashes unangetastet
    zeilen[2] = JSON.stringify(event);
    schreibeZeilen(EVENTS_FILE, zeilen);

    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.brokenAtIndex).toBe(2);
    expect(ergebnis.brokenEventId).toBe(event.event_id);
    expect(ergebnis.reason).toContain('event_hash stimmt nicht');
  });

  it('erkennt eine gelöschte Zeile in der Mitte', () => {
    const zeilen = liesZeilen(EVENTS_FILE);
    zeilen.splice(1, 1); // Event 1 löschen
    schreibeZeilen(EVENTS_FILE, zeilen);

    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.brokenAtIndex).toBe(1);
    expect(ergebnis.reason).toContain('prev_event_hash');
  });

  it('erkennt eine gelöschte letzte Zeile über die Zeilenanzahl', () => {
    const zeilen = liesZeilen(EVENTS_FILE);
    zeilen.pop();
    schreibeZeilen(EVENTS_FILE, zeilen);

    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.brokenAtIndex).toBe(3);
    expect(ergebnis.reason).toContain('Anzahl der Zeilen weicht ab');
  });

  it('wertet das transiente Schreibfenster einer OFFENEN Session (events = kette + 1) NICHT als ungültig', () => {
    // appendEvent schreibt events.jsonl VOR hash-chain.jsonl; ein Live-Leser kann
    // die noch offene Session zwischen beiden Appends mit genau EINER un-verketteten
    // Event-Zeile erwischen. Das ist Nebenläufigkeit, kein Angriff — der voll
    // verkettete Präfix bleibt gültig, damit der Live-Kanal keine Falsch-Alarme wirft.
    const chainZeilen = liesZeilen(HASH_CHAIN_FILE);
    chainZeilen.pop(); // Kette hinkt um genau eine (noch nicht geschriebene) Zeile hinterher
    schreibeZeilen(HASH_CHAIN_FILE, chainZeilen);

    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(true);
  });

  it('bleibt hart bei umgekehrter Längen-Abweichung (kette > events) einer offenen Session', () => {
    const eventZeilen = liesZeilen(EVENTS_FILE);
    eventZeilen.pop(); // events hinkt hinterher → echte Kürzung, kein Schreibfenster
    schreibeZeilen(EVENTS_FILE, eventZeilen);

    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.reason).toContain('Anzahl der Zeilen weicht ab');
  });

  it('erkennt eine eingefügte Zeile', () => {
    const zeilen = liesZeilen(EVENTS_FILE);
    zeilen.splice(2, 0, zeilen[1] as string); // Kopie von Event 1 an Position 2 einfügen
    schreibeZeilen(EVENTS_FILE, zeilen);

    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.brokenAtIndex).toBe(2);
  });

  it('erkennt Manipulation an hash-chain.jsonl', () => {
    const zeilen = liesZeilen(HASH_CHAIN_FILE);
    const eintrag = JSON.parse(zeilen[2] as string) as { event_hash: string };
    eintrag.event_hash = `sha256:${'f'.repeat(64)}`;
    zeilen[2] = JSON.stringify(eintrag);
    schreibeZeilen(HASH_CHAIN_FILE, zeilen);

    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.brokenAtIndex).toBe(2);
    expect(ergebnis.reason).toContain('hash-chain.jsonl');
  });

  it('erkennt kaputtes JSON in events.jsonl', () => {
    const zeilen = liesZeilen(EVENTS_FILE);
    zeilen[0] = '{kein json';
    schreibeZeilen(EVENTS_FILE, zeilen);

    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.reason).toContain('kein gültiges JSON');
  });

  it('Angriffstest Suffix-Truncation: letzte Zeile aus BEIDEN Dateien entfernt → ungültig (finalisierte Session)', () => {
    // Finalisierte Session mit 4 Events (session.start … session.end) aufbauen:
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId: 'trunc1',
      root: tmpRoot,
    });
    for (const typ of ['session.start', 'tool.pre', 'tool.post', 'session.end'] as const) {
      store.appendEvent(
        makeEventInput({ event_type: typ, session: { session_id: 'trunc1', cwd: '/tmp/projekt' } }),
      );
    }
    store.finalizeSession();
    expect(verifyChain(store.sessionDir).valid).toBe(true);

    // Angriff: die letzte Zeile aus events.jsonl UND hash-chain.jsonl löschen —
    // die Kette bleibt in sich konsistent, MUSS aber als ungültig erkannt werden.
    for (const datei of [EVENTS_FILE, HASH_CHAIN_FILE]) {
      const zeilen = readFileSync(path.join(store.sessionDir, datei), 'utf8')
        .split('\n')
        .filter((zeile) => zeile.trim() !== '');
      zeilen.pop();
      writeFileSync(
        path.join(store.sessionDir, datei),
        zeilen.map((zeile) => `${zeile}\n`).join(''),
        'utf8',
      );
    }

    const ergebnis = verifyChain(store.sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.reason).toContain('event_count');
  });

  it('Angriffstest: manifest.event_count passend gefälscht → session.end-Abschluss fehlt → ungültig', () => {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId: 'trunc2',
      root: tmpRoot,
    });
    for (const typ of ['session.start', 'tool.post', 'session.end'] as const) {
      store.appendEvent(
        makeEventInput({ event_type: typ, session: { session_id: 'trunc2', cwd: '/tmp/projekt' } }),
      );
    }
    store.finalizeSession();

    // Angriff: Suffix-Truncation + Manifest-Zähler passend nachziehen.
    for (const datei of [EVENTS_FILE, HASH_CHAIN_FILE]) {
      const zeilen = readFileSync(path.join(store.sessionDir, datei), 'utf8')
        .split('\n')
        .filter((zeile) => zeile.trim() !== '');
      zeilen.pop();
      writeFileSync(
        path.join(store.sessionDir, datei),
        zeilen.map((zeile) => `${zeile}\n`).join(''),
        'utf8',
      );
    }
    const manifestPfad = path.join(store.sessionDir, 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPfad, 'utf8')) as {
      hash_chain: { event_count: number };
    };
    manifest.hash_chain.event_count = 2;
    writeFileSync(manifestPfad, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

    const ergebnis = verifyChain(store.sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.reason).toContain('session.end');
  });

  it('Angriffstest: vollständige Leerung beider Dateien einer finalisierten Session → ungültig', () => {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId: 'trunc3',
      root: tmpRoot,
    });
    for (const typ of ['session.start', 'session.end'] as const) {
      store.appendEvent(
        makeEventInput({ event_type: typ, session: { session_id: 'trunc3', cwd: '/tmp/projekt' } }),
      );
    }
    store.finalizeSession();
    writeFileSync(path.join(store.sessionDir, EVENTS_FILE), '', 'utf8');
    writeFileSync(path.join(store.sessionDir, HASH_CHAIN_FILE), '', 'utf8');

    const ergebnis = verifyChain(store.sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.reason).toContain('vollständig entfernt');
  });

  it('Angriffstest Finalized→Open-Downgrade: finalized_at=null + Suffix-Truncation → ungültig', () => {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId: 'down1',
      root: tmpRoot,
    });
    for (const typ of ['session.start', 'tool.pre', 'tool.post', 'session.end'] as const) {
      store.appendEvent(
        makeEventInput({ event_type: typ, session: { session_id: 'down1', cwd: '/tmp/projekt' } }),
      );
    }
    store.finalizeSession();
    expect(verifyChain(store.sessionDir).valid).toBe(true);

    // ANGRIFF: finalized_at auf null zurücksetzen (Downgrade auf „offen"),
    // damit event_count-, session.end- und Datei-Hash-Prüfung übersprungen
    // würden — dann beide Dateien um die letzten 2 Zeilen kürzen (das
    // brisante tool.post + session.end verschwinden spurlos).
    const manifestPfad = path.join(store.sessionDir, 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPfad, 'utf8')) as {
      finalized_at: string | null;
    };
    manifest.finalized_at = null;
    writeFileSync(manifestPfad, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    for (const datei of [EVENTS_FILE, HASH_CHAIN_FILE]) {
      const zeilen = readFileSync(path.join(store.sessionDir, datei), 'utf8')
        .split('\n')
        .filter((zeile) => zeile.trim() !== '');
      writeFileSync(
        path.join(store.sessionDir, datei),
        zeilen
          .slice(0, -2)
          .map((zeile) => `${zeile}\n`)
          .join(''),
        'utf8',
      );
    }

    const ergebnis = verifyChain(store.sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.reason).toContain('Downgrade');
  });

  it('Angriffstest Downgrade + vollständige Leerung beider Dateien → ungültig', () => {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId: 'down2',
      root: tmpRoot,
    });
    for (const typ of ['session.start', 'session.end'] as const) {
      store.appendEvent(
        makeEventInput({ event_type: typ, session: { session_id: 'down2', cwd: '/tmp/projekt' } }),
      );
    }
    store.finalizeSession();

    const manifestPfad = path.join(store.sessionDir, 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPfad, 'utf8')) as {
      finalized_at: string | null;
    };
    manifest.finalized_at = null;
    writeFileSync(manifestPfad, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    writeFileSync(path.join(store.sessionDir, EVENTS_FILE), '', 'utf8');
    writeFileSync(path.join(store.sessionDir, HASH_CHAIN_FILE), '', 'utf8');

    const ergebnis = verifyChain(store.sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.reason).toContain('Downgrade');
  });

  it('Angriffstest Downgrade: auch bei geleerter files-Map verrät hash_chain.valid die Finalisierung', () => {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId: 'down3',
      root: tmpRoot,
    });
    for (const typ of ['session.start', 'tool.post', 'session.end'] as const) {
      store.appendEvent(
        makeEventInput({ event_type: typ, session: { session_id: 'down3', cwd: '/tmp/projekt' } }),
      );
    }
    store.finalizeSession();

    // ANGRIFF: finalized_at=null UND files geleert — hash_chain.valid bleibt gesetzt.
    const manifestPfad = path.join(store.sessionDir, 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPfad, 'utf8')) as {
      finalized_at: string | null;
      files: Record<string, string>;
    };
    manifest.finalized_at = null;
    manifest.files = {};
    writeFileSync(manifestPfad, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    for (const datei of [EVENTS_FILE, HASH_CHAIN_FILE]) {
      const zeilen = readFileSync(path.join(store.sessionDir, datei), 'utf8')
        .split('\n')
        .filter((zeile) => zeile.trim() !== '');
      writeFileSync(
        path.join(store.sessionDir, datei),
        zeilen
          .slice(0, -1)
          .map((zeile) => `${zeile}\n`)
          .join(''),
        'utf8',
      );
    }

    const ergebnis = verifyChain(store.sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.reason).toContain('hash_chain.valid');
  });

  it('eine legitim OFFENE Session (files leer, valid null, event_count 0) bleibt gültig', () => {
    // baueSession finalisiert nicht — das Manifest hat den Offen-Zustand.
    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(true);
    expect(ergebnis.eventCount).toBe(4);
  });

  it('meldet abweichende Datei-Hashes einer finalisierten Session (manifest.files)', () => {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId: 'files1',
      root: tmpRoot,
    });
    for (const typ of ['session.start', 'session.end'] as const) {
      store.appendEvent(
        makeEventInput({ event_type: typ, session: { session_id: 'files1', cwd: '/tmp/projekt' } }),
      );
    }
    store.finalizeSession();
    // Manifest-Hash der events.jsonl verfälschen (Kette selbst bleibt intakt):
    const manifestPfad = path.join(store.sessionDir, 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPfad, 'utf8')) as {
      files: Record<string, string>;
    };
    manifest.files[EVENTS_FILE] = `sha256:${'0'.repeat(64)}`;
    writeFileSync(manifestPfad, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

    const ergebnis = verifyChain(store.sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.reason).toContain('Datei-Hash von events.jsonl');
  });

  it('erkennt ein manipuliertes erstes Event (Genesis-Bruch)', () => {
    const zeilen = liesZeilen(EVENTS_FILE);
    const event = JSON.parse(zeilen[0] as string) as {
      integrity: { prev_event_hash: string };
    };
    event.integrity.prev_event_hash = genesisHash('fremde-session');
    zeilen[0] = JSON.stringify(event);
    schreibeZeilen(EVENTS_FILE, zeilen);

    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.brokenAtIndex).toBe(0);
  });
});

describe('verifyChain: Session-ID-Bindung des Manifests', () => {
  /** Baut eine FINALISIERTE Session und liefert den Session-Ordner. */
  function baueFinalisierteSession(sessionId: string): string {
    const store = SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId,
      root: tmpRoot,
    });
    for (const typ of ['session.start', 'tool.post', 'session.end'] as const) {
      store.appendEvent(
        makeEventInput({
          event_type: typ,
          session: { session_id: sessionId, cwd: '/tmp/projekt' },
        }),
      );
    }
    store.finalizeSession();
    return store.sessionDir;
  }

  function schreibeManifestSessionId(dir: string, neueId: string): void {
    const manifestPfad = path.join(dir, 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPfad, 'utf8')) as {
      session: { session_id: string };
    };
    manifest.session.session_id = neueId;
    writeFileSync(manifestPfad, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  }

  it('Angriffstest: session.session_id einer FINALISIERTEN Session im Manifest geändert → ungültig', () => {
    const dir = baueFinalisierteSession('bind1');
    expect(verifyChain(dir).valid).toBe(true);

    // ANGRIFF (Repro): nur manifest.session.session_id ändern,
    // events.jsonl/hash-chain.jsonl bleiben unangetastet.
    schreibeManifestSessionId(dir, 'fremde-session');

    const ergebnis = verifyChain(dir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.brokenAtIndex).toBe(0);
    expect(ergebnis.reason).toContain('session.session_id');
  });

  it('Angriffstest: session.session_id einer OFFENEN Session im Manifest geändert → ungültig', () => {
    // baueSession (beforeEach) legt eine offene Session mit session_id "abc123" an.
    expect(verifyChain(sessionDir).valid).toBe(true);
    schreibeManifestSessionId(sessionDir, 'umgeschrieben');

    const ergebnis = verifyChain(sessionDir);
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.reason).toContain('session.session_id');
  });

  it('unveränderte finalisierte Session bleibt trotz Bindungs-Prüfung gültig', () => {
    const dir = baueFinalisierteSession('bind2');
    expect(verifyChain(dir)).toEqual({ valid: true, eventCount: 3 });
  });
});
