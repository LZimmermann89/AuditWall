import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { appendDateiSicher } from './fs-guards.js';
import { verifyChain } from './hash-chain.js';
import {
  EVIDENCE_SUBDIRS,
  SESSION_FILES,
  SESSION_LOCK_FILE,
  SessionStore,
  listSessions,
  listSessionsById,
  loadSession,
  loadSessionManifest,
  pseudonymizedMachineName,
  readLastEventHash,
  renderSessionMd,
  sessionManifestSchema,
  withOpenLock,
} from './store.js';
import { makeEventInput } from './testing/fixtures.js';

let tmpRoot: string;

function openTestSession(sessionId = 'abc123'): SessionStore {
  return SessionStore.openSession({
    agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
    sessionId,
    cwd: '/tmp/projekt',
    workspace: 'firma-x',
    root: tmpRoot,
    startedAt: new Date('2026-07-05T14:32:10Z'),
    toolVersion: '0.1.0',
  });
}

/** Damit zwei Akten nicht denselben Anlegezeitpunkt tragen. */
function warteEineMillisekunde(): void {
  const start = Date.now();
  while (Date.now() <= start);
}

beforeEach(() => {
  tmpRoot = mkdtempSync(path.join(os.tmpdir(), 'auditwall-store-'));
});

afterEach(() => {
  rmSync(tmpRoot, { recursive: true, force: true });
});

describe('SessionStore.openSession: Ordnerstruktur', () => {
  it('legt alle Pflichtdateien und -ordner an', () => {
    const store = openTestSession();
    expect(store.sessionDir).toBe(
      path.join(
        tmpRoot,
        'firma-x',
        'sessions',
        '2026-07-05',
        '2026-07-05T14-32-10Z-claude-code-abc123',
      ),
    );
    for (const datei of Object.values(SESSION_FILES)) {
      expect(existsSync(path.join(store.sessionDir, datei)), datei).toBe(true);
    }
    expect(EVIDENCE_SUBDIRS).toEqual(['diffs', 'snapshots', 'command-output', 'redaction-reports']);
    for (const unterordner of EVIDENCE_SUBDIRS) {
      const pfad = path.join(store.sessionDir, 'evidence', unterordner);
      expect(statSync(pfad).isDirectory(), pfad).toBe(true);
    }
    expect(statSync(path.join(store.sessionDir, 'export')).isDirectory()).toBe(true);
  });

  it('überschreibt keine bestehende Session (numerisches Suffix)', () => {
    const a = openTestSession();
    const b = openTestSession();
    expect(b.sessionDir).not.toBe(a.sessionDir);
    expect(b.sessionDir).toBe(`${a.sessionDir}-2`);
  });

  it('schreibt ein initiales Manifest mit den sekundären Nachweisen', () => {
    const store = openTestSession();
    const roh: unknown = JSON.parse(
      readFileSync(path.join(store.sessionDir, SESSION_FILES.manifest), 'utf8'),
    );
    const manifest = sessionManifestSchema.parse(roh);
    expect(manifest.schema_version).toBe('0.1.0');
    expect(manifest.workspace).toBe('firma-x');
    expect(manifest.session.session_id).toBe('abc123');
    expect(manifest.redaction_mode).toBe(2); // Default: Modus 2 (Standard)
    expect(manifest.user_id).toBeNull(); // Default: nicht erfasst
    expect(manifest.sbom_hash).toBeNull(); // ohne SBOM leer
    expect(manifest.repo_hash).toBeNull();
    expect(manifest.hook_config_hash).toBeNull();
    expect(manifest.network_selftest).toBeNull();
    expect(manifest.machine_name).toMatch(/^sha256:[0-9a-f]{16}$/);
    expect(manifest.machine_name).not.toContain(os.hostname());
    expect(manifest.finalized_at).toBeNull();
    expect(manifest.hash_chain).toEqual({ valid: null, event_count: 0 });
  });

  it('lehnt eine leere sessionId ab', () => {
    expect(() =>
      SessionStore.openSession({
        agent: { name: 'a', version: 'v', model: 'm' },
        sessionId: '   ',
        root: tmpRoot,
      }),
    ).toThrowError(/sessionId darf nicht leer sein/);
  });
});

describe('SessionStore.appendEvent', () => {
  it('hängt eine Zeile pro Event an events.jsonl und hash-chain.jsonl an', () => {
    const store = openTestSession();
    const e1 = store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    const e2 = store.appendEvent(makeEventInput());
    expect(store.appendedEventCount).toBe(2);
    expect(e2.integrity.prev_event_hash).toBe(e1.integrity.event_hash);
    expect(store.lastEventHash).toBe(e2.integrity.event_hash);

    const eventZeilen = readFileSync(path.join(store.sessionDir, SESSION_FILES.events), 'utf8')
      .split('\n')
      .filter((zeile) => zeile !== '');
    const kettenZeilen = readFileSync(path.join(store.sessionDir, SESSION_FILES.hashChain), 'utf8')
      .split('\n')
      .filter((zeile) => zeile !== '');
    expect(eventZeilen).toHaveLength(2);
    expect(kettenZeilen).toHaveLength(2);
    expect(JSON.parse(kettenZeilen[1] as string)).toEqual({
      event_id: e2.event_id,
      prev_event_hash: e2.integrity.prev_event_hash,
      event_hash: e2.integrity.event_hash,
    });
  });

  it('lehnt Events mit fremder session_id ab', () => {
    const store = openTestSession();
    const fremd = makeEventInput({ session: { session_id: 'fremd', cwd: '/tmp/projekt' } });
    expect(() => store.appendEvent(fremd)).toThrowError(/gehört nicht zu dieser Session/);
  });

  it('lehnt ungültige Event-Eingaben ab', () => {
    const store = openTestSession();
    expect(() => store.appendEvent(makeEventInput({ event_id: 'kaputt' }))).toThrowError(
      /Ungültige Event-Eingabe/,
    );
  });
});

describe('SessionStore.finalizeSession', () => {
  it('schreibt korrekte SHA-256-Datei-Hashes ins Manifest', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    store.appendEvent(makeEventInput({ event_type: 'session.end' }));
    const manifest = store.finalizeSession({ endedAt: new Date('2026-07-05T15:00:00Z') });

    expect(manifest.finalized_at).not.toBeNull();
    expect(manifest.session.ended_at).toBe('2026-07-05T15:00:00.000Z');
    expect(manifest.hash_chain).toEqual({ valid: true, event_count: 2 });

    const erwarteteDateien = [
      'events.jsonl',
      'hash-chain.jsonl',
      'policy-decisions.jsonl',
      'redactions.jsonl',
      'session.md',
    ];
    expect(Object.keys(manifest.files).sort()).toEqual([...erwarteteDateien].sort());
    for (const datei of erwarteteDateien) {
      const inhalt = readFileSync(path.join(store.sessionDir, datei));
      const erwartet = `sha256:${createHash('sha256').update(inhalt).digest('hex')}`;
      expect(manifest.files[datei], datei).toBe(erwartet);
    }

    // Manifest auf Platte entspricht dem Rückgabewert:
    const aufPlatte: unknown = JSON.parse(
      readFileSync(path.join(store.sessionDir, SESSION_FILES.manifest), 'utf8'),
    );
    expect(sessionManifestSchema.parse(aufPlatte)).toEqual(manifest);
    // und die Kette ist unabhängig verifizierbar:
    expect(verifyChain(store.sessionDir).valid).toBe(true);
  });

  it('weist manifest.files-Schlüssel mit Pfadnavigation/Separatoren fail-closed ab', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    store.appendEvent(makeEventInput({ event_type: 'session.end' }));
    store.finalizeSession({ endedAt: new Date('2026-07-05T15:00:00Z') });

    const roh = JSON.parse(
      readFileSync(path.join(store.sessionDir, SESSION_FILES.manifest), 'utf8'),
    ) as { files: Record<string, string> };

    // Ein legitimer evidence-Pfad mit „/" bleibt gültig …
    const legit = {
      ...roh,
      files: { ...roh.files, 'evidence/diffs/01ABC.diff': 'sha256:deadbeef' },
    };
    expect(sessionManifestSchema.safeParse(legit).success).toBe(true);

    // … aber jeder Ausbruchs-/Navigations-Schlüssel wird abgewiesen.
    for (const boeser of [
      '../../../../../../etc/passwd',
      '../../secret',
      'evidence/../../escape',
      '/etc/passwd',
      'evidence\\..\\..\\escape',
      '.',
      '..',
      'evidence/./x',
    ]) {
      const manifest = { ...roh, files: { ...roh.files, [boeser]: 'sha256:deadbeef' } };
      expect(sessionManifestSchema.safeParse(manifest).success, boeser).toBe(false);
    }
  });

  it('erzeugt session.md mit gültiger Fußzeile und verweigert weitere Events', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    store.appendEvent(makeEventInput({ event_type: 'session.end' }));
    store.finalizeSession();
    const md = readFileSync(path.join(store.sessionDir, SESSION_FILES.sessionMd), 'utf8');
    expect(md).toContain('Hash-Kette: gültig');
    expect(() => store.appendEvent(makeEventInput())).toThrowError(/bereits finalisiert/);
    expect(() => store.finalizeSession()).toThrowError(/bereits finalisiert/);
  });

  it('verweigert die Finalisierung ohne abschließendes session.end-Event (Kettenabschluss)', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    expect(() => store.finalizeSession()).toThrowError(/session\.end/);
    // Auch eine komplett leere Session kann nicht finalisiert werden:
    const leer = openTestSession('leer77');
    expect(() => leer.finalizeSession()).toThrowError(/session\.end/);
  });
});

describe('SessionStore.updateSessionMdSnapshot (Regression: Snapshot unter Sperre)', () => {
  it('erzeugt session.md für eine offene Session mit gültigem Kettenstatus', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    store.appendEvent(makeEventInput({ event_type: 'prompt.user' }));
    store.updateSessionMdSnapshot();
    const md = readFileSync(path.join(store.sessionDir, SESSION_FILES.sessionMd), 'utf8');
    // Konsistenter Snapshot unter der Sperre → niemals ein Fehlalarm „ungültig".
    expect(md).toContain('gültig');
    expect(md).not.toContain('ungültig');
  });

  it('ist nach Finalisierung ein No-Op (kein Überschreiben der Fußzeile)', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    store.appendEvent(makeEventInput({ event_type: 'session.end' }));
    store.finalizeSession();
    const vorher = readFileSync(path.join(store.sessionDir, SESSION_FILES.sessionMd), 'utf8');
    store.updateSessionMdSnapshot();
    const nachher = readFileSync(path.join(store.sessionDir, SESSION_FILES.sessionMd), 'utf8');
    expect(nachher).toBe(vorher);
  });
});

describe('session.md einer laufenden Sitzung', () => {
  const lies = (dir: string): string =>
    readFileSync(path.join(dir, SESSION_FILES.sessionMd), 'utf8');

  it('verweist bis zum Abschluss auf die Ereignisse und behauptet keinen Stand', () => {
    const store = openTestSession();
    const anfang = lies(store.sessionDir);
    expect(anfang).toContain('# Audit-Session abc123');
    expect(anfang).toContain('noch nicht abgeschlossen');
    expect(anfang).toContain('auditwall report');
    expect(anfang).toContain('| Workspace | firma-x |');
    expect(anfang).not.toMatch(/Events:|Hash-Kette:|## Timeline/);

    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    expect(lies(store.sessionDir)).toBe(anfang);
    store.appendEvent(makeEventInput({ event_type: 'session.end' }));
    store.finalizeSession();
    expect(lies(store.sessionDir)).toContain('Session gestartet');
    expect(lies(store.sessionDir)).not.toMatch(/noch nicht abgeschlossen/);
    // Für eine abgeschlossene Akte kommt dasselbe heraus wie beim Abschluss.
    expect(renderSessionMd(store.sessionDir)).toBe(lies(store.sessionDir));
  });

  it('nennt einen auf Abruf erzeugten Stand einen Zwischenstand', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    store.updateSessionMdSnapshot();
    expect(lies(store.sessionDir)).toContain('> Zwischenstand:');
    expect(lies(store.sessionDir)).toContain('- Events: 1');
    expect(lies(store.sessionDir)).toBe(renderSessionMd(store.sessionDir));
  });
});

describe('Anhängen an lange Akten', () => {
  it('liest nur das Ende der Kette, nicht die ganze Akte', () => {
    const store = openTestSession();
    for (let i = 0; i < 60; i += 1) store.appendEvent(makeEventInput());
    const kette = path.join(store.sessionDir, SESSION_FILES.hashChain);
    const zeilen = readFileSync(kette, 'utf8').split('\n');
    expect(zeilen.join('\n').length).toBeGreaterThan(8192);
    // Eine unlesbare frühe Stelle fällt beim Prüfen auf, beim Anhängen stört sie nicht.
    writeFileSync(kette, ['kaputt', ...zeilen.slice(1)].join('\n'));
    writeFileSync(path.join(store.sessionDir, SESSION_FILES.events), 'kaputt\n');
    const letzter = store.lastEventHash;
    const neu = SessionStore.resumeSession(store.sessionDir).appendEvent(makeEventInput());
    expect(neu.integrity.prev_event_hash).toBe(letzter);
  });

  it('findet die letzte Zeile auch hinter Leerzeilen und wenn sie sehr lang ist', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput());
    const kette = path.join(store.sessionDir, SESSION_FILES.hashChain);
    const eintrag = (hash: string, fuellung: number): string =>
      JSON.stringify({ event_id: 'ü'.repeat(fuellung), event_hash: `sha256:${hash.repeat(64)}` });
    for (const [fuellung, ende] of [
      [0, ''],
      [0, '\n\n  \n'],
      [3000, '\n'],
      [50_000, '\n'],
      [0, '\n'.repeat(5000)],
    ] as const) {
      writeFileSync(kette, `${eintrag('a', 10)}\n${eintrag('b', fuellung)}${ende}`);
      expect(readLastEventHash(store.sessionDir)).toBe(`sha256:${'b'.repeat(64)}`);
      writeFileSync(kette, `${eintrag('b', fuellung)}${ende}`);
      expect(readLastEventHash(store.sessionDir)).toBe(`sha256:${'b'.repeat(64)}`);
    }
    writeFileSync(kette, ' \n'.repeat(5000));
    expect(readLastEventHash(store.sessionDir)).toBeNull();
    rmSync(kette);
    expect(readLastEventHash(store.sessionDir)).toBeNull();
  });

  it('schließt an Ereignisse an, die ein anderer Prozess inzwischen angehängt hat', () => {
    const einer = openTestSession();
    const anderer = SessionStore.resumeSession(einer.sessionDir);
    einer.appendEvent(makeEventInput({ event_type: 'session.start' }));
    anderer.appendEvent(makeEventInput());
    einer.appendEvent(makeEventInput());
    expect(einer.appendedEventCount).toBe(3);
    expect(verifyChain(einer.sessionDir)).toEqual({ valid: true, eventCount: 3 });
  });
});

describe('SessionStore.resumeSession', () => {
  it('setzt die Hash-Kette einer offenen Session prozessübergreifend lückenlos fort', () => {
    const erste = openTestSession();
    erste.appendEvent(makeEventInput({ event_type: 'session.start' }));
    erste.appendEvent(makeEventInput({ event_type: 'prompt.user' }));
    const letzterHash = erste.lastEventHash;

    // Simuliert einen neuen CLI-Prozess: gleiche Session, neuer Store.
    const fortgesetzt = SessionStore.resumeSession(erste.sessionDir);
    expect(fortgesetzt.sessionId).toBe('abc123');
    expect(fortgesetzt.appendedEventCount).toBe(2);
    expect(fortgesetzt.lastEventHash).toBe(letzterHash);

    fortgesetzt.appendEvent(makeEventInput({ event_type: 'session.end' }));
    const manifest = fortgesetzt.finalizeSession();
    expect(manifest.hash_chain).toEqual({ valid: true, event_count: 3 });
    expect(verifyChain(erste.sessionDir).valid).toBe(true);
  });

  it('startet bei leerer Kette wieder beim Genesis-Hash', () => {
    const erste = openTestSession('leer42');
    const fortgesetzt = SessionStore.resumeSession(erste.sessionDir);
    expect(fortgesetzt.appendedEventCount).toBe(0);
    fortgesetzt.appendEvent(
      makeEventInput({
        event_type: 'session.start',
        session: { session_id: 'leer42', cwd: '/tmp/projekt' },
      }),
    );
    expect(verifyChain(erste.sessionDir).valid).toBe(true);
  });

  it('verweigert das Fortsetzen einer finalisierten Session', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    store.appendEvent(makeEventInput({ event_type: 'session.end' }));
    store.finalizeSession();
    expect(() => SessionStore.resumeSession(store.sessionDir)).toThrowError(/bereits finalisiert/);
  });

  it('hält die Kette auch bei parallelen Schreibern gültig (kein Fehlalarm)', () => {
    const erste = openTestSession('par1');
    erste.appendEvent(
      makeEventInput({
        event_type: 'session.start',
        session: { session_id: 'par1', cwd: '/tmp/projekt' },
      }),
    );

    // Zwei „Prozesse" setzen dieselbe Session fort und lesen denselben Ketten-Kopf …
    const prozessA = SessionStore.resumeSession(erste.sessionDir);
    const prozessB = SessionStore.resumeSession(erste.sessionDir);
    expect(prozessA.lastEventHash).toBe(prozessB.lastEventHash);

    // … und hängen dann beide an. Ohne Kopf-Abgleich unter der Session-Sperre
    // entstünden zwei Events mit identischem prev_event_hash (Kettenbruch).
    prozessA.appendEvent(
      makeEventInput({
        event_type: 'tool.post',
        session: { session_id: 'par1', cwd: '/tmp/projekt' },
      }),
    );
    prozessB.appendEvent(
      makeEventInput({
        event_type: 'tool.post',
        session: { session_id: 'par1', cwd: '/tmp/projekt' },
      }),
    );

    const ergebnis = verifyChain(erste.sessionDir);
    expect(ergebnis.valid).toBe(true);
    expect(ergebnis.eventCount).toBe(3);
  });

  it('räumt eine verwaiste Sperrdatei ab und hängt danach an', () => {
    const store = openTestSession('lock1');
    const lockPfad = path.join(store.sessionDir, '.lock');
    writeFileSync(lockPfad, '99999\n', 'utf8');
    // Sperrdatei künstlich altern lassen (verwaister Prozess):
    const alt = new Date(Date.now() - 60_000);
    utimesSync(lockPfad, alt, alt);

    const event = store.appendEvent(
      makeEventInput({
        event_type: 'session.start',
        session: { session_id: 'lock1', cwd: '/tmp/projekt' },
      }),
    );
    expect(event.event_type).toBe('session.start');
    expect(existsSync(lockPfad)).toBe(false); // Sperre wurde wieder freigegeben
    expect(verifyChain(store.sessionDir).valid).toBe(true);
  });

  it('wirft deutsche Fehler bei kaputter hash-chain.jsonl', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    const kettePfad = path.join(store.sessionDir, SESSION_FILES.hashChain);
    writeFileSync(kettePfad, 'kein json\n', 'utf8');
    expect(() => SessionStore.resumeSession(store.sessionDir)).toThrowError(/kein gültiges JSON/);
    writeFileSync(kettePfad, `${JSON.stringify({ event_hash: 'kaputt' })}\n`, 'utf8');
    expect(() => SessionStore.resumeSession(store.sessionDir)).toThrowError(
      /keinen gültigen event_hash/,
    );
  });
});

describe('loadSessionManifest', () => {
  it('lädt das Manifest ohne Events und validiert es', () => {
    const store = openTestSession();
    const manifest = loadSessionManifest(store.sessionDir);
    expect(manifest.session.session_id).toBe('abc123');
    expect(manifest.finalized_at).toBeNull();
  });
});

describe('listSessions / loadSession', () => {
  it('findet Sessions unterhalb des Roots und lädt sie vollständig', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    store.appendEvent(makeEventInput({ event_type: 'session.end' }));
    store.finalizeSession();

    const liste = listSessions(tmpRoot);
    expect(liste).toHaveLength(1);
    const eintrag = liste[0];
    expect(eintrag?.workspace).toBe('firma-x');
    expect(eintrag?.date).toBe('2026-07-05');
    expect(eintrag?.sessionDir).toBe(store.sessionDir);
    expect(eintrag?.manifest?.session.session_id).toBe('abc123');

    const geladen = loadSession(store.sessionDir);
    expect(geladen.events).toHaveLength(2);
    expect(geladen.manifest.hash_chain.valid).toBe(true);
    expect(geladen.policyDecisions).toEqual([]);
  });

  it('liest policy-decisions.jsonl mit und übergeht kaputte Zeilen', () => {
    const store = openTestSession();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    writeFileSync(
      path.join(store.sessionDir, SESSION_FILES.policyDecisions),
      '{"event_id":"evt_1","aktion":"block"}\n{kaputt\n\n{"event_id":"evt_2"}\n',
    );
    expect(loadSession(store.sessionDir).policyDecisions).toEqual([
      { event_id: 'evt_1', aktion: 'block' },
      { event_id: 'evt_2' },
    ]);
  });

  it('liefert eine leere Liste für leere/unbekannte Roots und überspringt .auditwall', () => {
    expect(listSessions(tmpRoot)).toEqual([]);
    expect(listSessions(path.join(tmpRoot, 'gibt-es-nicht'))).toEqual([]);
  });

  it('wirft deutsche Fehler bei fehlendem Manifest', () => {
    expect(() => loadSession(path.join(tmpRoot, 'nix'))).toThrowError(/manifest.json fehlt/);
  });
});

describe('listSessionsById', () => {
  function oeffne(sessionId: string, workspace: string, startedAt: string): string {
    return SessionStore.openSession({
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      sessionId,
      workspace,
      root: tmpRoot,
      startedAt: new Date(startedAt),
    }).sessionDir;
  }

  it('findet alle Akten einer Sitzung über Workspaces hinweg, die älteste zuerst', () => {
    const id = '3f0c2a51-aaaa-4bbb-8ccc-1234567890ab';
    // Nach Pfad läge „z“ hinten, angelegt wurde es zuerst.
    const erste = oeffne(id, 'z', '2026-07-05T14:32:10Z');
    warteEineMillisekunde();
    const zweite = oeffne(id, 'a', '2026-07-05T14:32:10Z');
    warteEineMillisekunde();
    const dritte = oeffne(id, 'a', '2026-07-05T14:32:10Z'); // gleicher Name, laufende Nummer
    oeffne('3f0c2a51-bbbb', 'a', '2026-07-05T14:32:10Z');
    expect(dritte).toMatch(/3f0c2a51-\d+$/);
    expect(listSessionsById(tmpRoot, id).map((s) => s.sessionDir)).toEqual([erste, zweite, dritte]);
    expect(listSessionsById(tmpRoot, '3f0c2a51')).toEqual([]);
  });

  it('kommt mit Sonderzeichen und einer Zahl am Ende der ID zurecht', () => {
    for (const id of ['lauf-1', '../x/y', '...', 'a b']) {
      const ordner = oeffne(id, 'w', '2026-07-05T14:32:10Z');
      expect(listSessionsById(tmpRoot, id).map((s) => s.sessionDir)).toEqual([ordner]);
    }
  });

  it('liest nur Manifeste, deren Ordner zur ID passt', () => {
    oeffne('abc123', 'w', '2026-07-05T14:32:10Z');
    const andere = oeffne('zzz999', 'w', '2026-07-05T14:32:10Z');
    const manifest = path.join(andere, SESSION_FILES.manifest);
    writeFileSync(manifest, readFileSync(manifest, 'utf8').replaceAll('zzz999', 'abc123'));
    expect(listSessionsById(tmpRoot, 'abc123')).toHaveLength(1);
  });
});

describe('readLastEventHash', () => {
  it('liefert den Hash des letzten Ereignisses, sonst null', () => {
    const store = openTestSession();
    expect(readLastEventHash(store.sessionDir)).toBeNull();
    store.appendEvent(makeEventInput({ event_type: 'session.start' }));
    const letztes = store.appendEvent(makeEventInput());
    expect(readLastEventHash(store.sessionDir)).toBe(letztes.integrity.event_hash);
    writeFileSync(path.join(store.sessionDir, SESSION_FILES.hashChain), 'kaputt\n');
    expect(readLastEventHash(store.sessionDir)).toBeNull();
  });
});

describe('withOpenLock', () => {
  it('hält die Sperre während des Anlegens und gibt sie auch nach einem Fehler frei', () => {
    const sperre = path.join(tmpRoot, '.auditwall', SESSION_LOCK_FILE);
    expect(withOpenLock(tmpRoot, () => existsSync(sperre))).toBe(true);
    expect(existsSync(sperre)).toBe(false);
    expect(() =>
      withOpenLock(tmpRoot, () => {
        throw new Error('voll');
      }),
    ).toThrowError('voll');
    expect(existsSync(sperre)).toBe(false);
  });
});

describe('pseudonymizedMachineName', () => {
  it('liefert einen sha256-Präfix ohne Klartext-Hostname', () => {
    const name = pseudonymizedMachineName('mein-macbook.local');
    expect(name).toMatch(/^sha256:[0-9a-f]{16}$/);
    expect(name).not.toContain('macbook');
    // deterministisch:
    expect(pseudonymizedMachineName('mein-macbook.local')).toBe(name);
  });
});

describe('SessionStore: ECHTE parallele Prozesse (Angriff auf die Sperre)', () => {
  it('zwei getrennte Node-Prozesse appenden gleichzeitig → Kette bleibt gültig', async () => {
    // Paket frisch bauen, damit die Kindprozesse exakt den aktuellen Code
    // aus dist/ ausführen (npm run verify baut ohnehin vor den Tests).
    const testDir = path.dirname(fileURLToPath(import.meta.url));
    const paketDir = path.resolve(testDir, '..');
    const repoRoot = path.resolve(paketDir, '..', '..');
    execFileSync(
      process.execPath,
      [path.join(repoRoot, 'node_modules', 'typescript', 'bin', 'tsc'), '-b', paketDir],
      { stdio: 'inherit' },
    );

    const store = openTestSession('mp1');
    store.appendEvent(
      makeEventInput({
        event_type: 'session.start',
        session: { session_id: 'mp1', cwd: '/tmp/projekt' },
      }),
    );

    const eventsProProzess = 15;
    const workerPfad = path.join(tmpRoot, 'parallel-writer.mjs');
    const distUrl = pathToFileURL(path.join(paketDir, 'dist', 'index.js')).href;
    writeFileSync(
      workerPfad,
      [
        `import { SessionStore, newEventId } from ${JSON.stringify(distUrl)};`,
        'const [sessionDir, anzahl] = process.argv.slice(2);',
        'for (let i = 0; i < Number(anzahl); i += 1) {',
        '  const store = SessionStore.resumeSession(sessionDir);',
        '  store.appendEvent({',
        "    schema_version: '0.1.0',",
        '    event_id: newEventId(),',
        "    event_type: 'tool.post',",
        "    agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },",
        "    session: { session_id: 'mp1', cwd: '/tmp/projekt' },",
        "    time: { observed_at: '2026-07-05T12:32:10.123Z' },",
        "    risk: { score: 0, level: 'none', signals: [] },",
        "    explanation: { summary: 'Parallel-Test', basis: ['event_type'] },",
        '  });',
        '}',
      ].join('\n'),
      'utf8',
    );

    // Zwei ECHTE parallele Prozesse (nicht derselbe Event-Loop):
    await Promise.all(
      [0, 1].map(
        () =>
          new Promise<void>((resolve, reject) => {
            const kind = spawn(
              process.execPath,
              [workerPfad, store.sessionDir, String(eventsProProzess)],
              { stdio: ['ignore', 'inherit', 'inherit'] },
            );
            kind.on('exit', (code) =>
              code === 0
                ? resolve()
                : reject(new Error(`Kindprozess endete mit Code ${String(code)}`)),
            );
            kind.on('error', reject);
          }),
      ),
    );

    const ergebnis = verifyChain(store.sessionDir);
    expect(ergebnis.valid).toBe(true);
    expect(ergebnis.eventCount).toBe(1 + 2 * eventsProProzess);
  }, 120_000);
});

describe('SessionStore: Symlink-Schutz (Pfad-Containment, Angriffstests)', () => {
  it('Angriffstest: events.jsonl als Symlink → appendEvent bricht ab, Zieldatei bleibt unberührt', () => {
    const store = openTestSession('sym1');
    store.appendEvent(makeEventInput({ session: { session_id: 'sym1', cwd: '/tmp/projekt' } }));

    // ANGRIFF: events.jsonl durch einen Symlink auf eine Datei AUSSERHALB
    // des Audit-Ordners ersetzen — Events würden dorthin umgelenkt.
    const zielPfad = path.join(tmpRoot, 'angreifer-ziel.txt');
    writeFileSync(zielPfad, 'unbeteiligter Inhalt\n', 'utf8');
    const eventsPfad = path.join(store.sessionDir, SESSION_FILES.events);
    rmSync(eventsPfad);
    symlinkSync(zielPfad, eventsPfad);

    expect(() =>
      store.appendEvent(makeEventInput({ session: { session_id: 'sym1', cwd: '/tmp/projekt' } })),
    ).toThrow(/symbolischer Link/);
    // Kein einziges Byte wurde in die Zieldatei geschrieben:
    expect(readFileSync(zielPfad, 'utf8')).toBe('unbeteiligter Inhalt\n');
  });

  it('Angriffstest: hash-chain.jsonl als Symlink → appendEvent bricht ab, Zieldatei bleibt unberührt', () => {
    const store = openTestSession('sym2');
    const zielPfad = path.join(tmpRoot, 'angreifer-kette.txt');
    writeFileSync(zielPfad, '', 'utf8');
    const kettePfad = path.join(store.sessionDir, SESSION_FILES.hashChain);
    rmSync(kettePfad);
    symlinkSync(zielPfad, kettePfad);

    expect(() =>
      store.appendEvent(makeEventInput({ session: { session_id: 'sym2', cwd: '/tmp/projekt' } })),
    ).toThrow(/symbolischer Link/);
    expect(readFileSync(zielPfad, 'utf8')).toBe('');
  });

  it('resumeSession lehnt eine Session mit symlinkter Kettendatei ab', () => {
    const store = openTestSession('sym3');
    store.appendEvent(makeEventInput({ session: { session_id: 'sym3', cwd: '/tmp/projekt' } }));
    const zielPfad = path.join(tmpRoot, 'angreifer-resume.txt');
    writeFileSync(zielPfad, '', 'utf8');
    const eventsPfad = path.join(store.sessionDir, SESSION_FILES.events);
    rmSync(eventsPfad);
    symlinkSync(zielPfad, eventsPfad);

    expect(() => SessionStore.resumeSession(store.sessionDir)).toThrow(/symbolischer Link/);
  });

  it('weist auch Nicht-Dateien (z. B. ein Verzeichnis) als Kettendatei ab', () => {
    const store = openTestSession('sym4');
    const eventsPfad = path.join(store.sessionDir, SESSION_FILES.events);
    rmSync(eventsPfad);
    mkdirSync(eventsPfad);
    expect(() =>
      store.appendEvent(makeEventInput({ session: { session_id: 'sym4', cwd: '/tmp/projekt' } })),
    ).toThrow(/keine reguläre Datei/);
  });

  it('openSession lehnt vorbereitete Symlinks im (wiederverwendeten) Zielordner ab', () => {
    // Ein Angreifer legt den Session-Ordner samt Symlink VOR dem Öffnen an —
    // openSession weicht dank Suffix-Logik auf einen frischen Ordner aus;
    // dieser Test prüft stattdessen den Guard direkt über touchAppendOnly:
    const zielPfad = path.join(tmpRoot, 'angreifer-touch.txt');
    writeFileSync(zielPfad, 'x', 'utf8');
    const linkPfad = path.join(tmpRoot, 'events.jsonl');
    symlinkSync(zielPfad, linkPfad);
    expect(() => appendDateiSicher(linkPfad, 'neu\n')).toThrow(/symbolischer Link/);
    expect(readFileSync(zielPfad, 'utf8')).toBe('x');
  });

  it('Angriffstest: manifest.json als Symlink → finalizeSession bricht ab, Zieldatei bleibt unberührt', () => {
    const store = openTestSession('sym-manifest');
    store.appendEvent(
      makeEventInput({
        event_type: 'session.start',
        session: { session_id: 'sym-manifest', cwd: '/tmp/projekt' },
      }),
    );
    store.appendEvent(
      makeEventInput({
        event_type: 'session.end',
        session: { session_id: 'sym-manifest', cwd: '/tmp/projekt' },
      }),
    );
    const zielPfad = path.join(tmpRoot, 'angreifer-manifest.txt');
    writeFileSync(zielPfad, 'unbeteiligt\n', 'utf8');
    const manifestPfad = path.join(store.sessionDir, SESSION_FILES.manifest);
    rmSync(manifestPfad);
    symlinkSync(zielPfad, manifestPfad);

    // session.md wird zuerst (regulär) geschrieben, dann der Manifest-Write
    // umgelenkt-verhindert:
    expect(() => store.finalizeSession()).toThrow(/symbolischer Link/);
    expect(readFileSync(zielPfad, 'utf8')).toBe('unbeteiligt\n');
  });

  it('Angriffstest: session.md als Symlink → finalizeSession bricht ab, Zieldatei bleibt unberührt', () => {
    const store = openTestSession('sym-md');
    store.appendEvent(
      makeEventInput({
        event_type: 'session.start',
        session: { session_id: 'sym-md', cwd: '/tmp/projekt' },
      }),
    );
    store.appendEvent(
      makeEventInput({
        event_type: 'session.end',
        session: { session_id: 'sym-md', cwd: '/tmp/projekt' },
      }),
    );
    const zielPfad = path.join(tmpRoot, 'angreifer-md.txt');
    writeFileSync(zielPfad, 'unbeteiligt\n', 'utf8');
    const mdPfad = path.join(store.sessionDir, SESSION_FILES.sessionMd);
    rmSync(mdPfad);
    symlinkSync(zielPfad, mdPfad);

    expect(() => store.finalizeSession()).toThrow(/symbolischer Link/);
    expect(readFileSync(zielPfad, 'utf8')).toBe('unbeteiligt\n');
  });

  it('Angriffstest: Dangling-Symlink an .lock → appendEvent wirft SCHNELL (kein Busy-Loop, kein Hang)', () => {
    const store = openTestSession('sym-lock');
    // Präparierter (toter) Symlink an der Sperrposition — der alte Busy-Loop
    // (writeFileSync 'wx' EEXIST → statSync folgt totem Link ENOENT → Retry
    // ohne Timeout/Sleep) rotierte hier endlos (CPU-DoS + spurloser Audit-
    // Verlust). Jetzt: harter Abbruch statt Hang.
    const lockPfad = path.join(store.sessionDir, SESSION_LOCK_FILE);
    symlinkSync(path.join(tmpRoot, 'gibt-es-nicht'), lockPfad);
    const t0 = Date.now();
    expect(() =>
      store.appendEvent(
        makeEventInput({
          event_type: 'session.start',
          session: { session_id: 'sym-lock', cwd: '/tmp/projekt' },
        }),
      ),
    ).toThrow(/Sicherheitsabbruch|Symlink|symbolischer/);
    expect(Date.now() - t0).toBeLessThan(2000);
  });
});
