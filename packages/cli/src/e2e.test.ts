/**
 * End-to-End-Tests der auditwall-CLI :
 *
 *   Kompletter Fluss session.start → prompt.user (mit Fake-AWS-Key, MUSS
 *   redigiert werden) → tool.pre/tool.post (npm test → Erklärung „Tests
 *   ausgeführt“) → session.end; danach verify = gültig; anschließend
 *   Manipulation einer events.jsonl-Zeile → verify meldet die exakte
 *   Bruchstelle und Exit-Code 1.
 *
 * Alles läuft gegen ein temporäres AUDITWALL_HOME — komplett offline.
 */

import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';

import { makeTestCtx, run, stdoutText, type TestCtx } from './testing/helpers.js';

const FAKE_AWS_KEY = 'AKIAABCDEFGHIJKLMNOP';
const SESSION_ID = 'e2e-abc123';

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

function sessionDir(): string {
  const sessions = listSessions(t.root);
  expect(sessions.length).toBeGreaterThan(0);
  return (sessions[sessions.length - 1] as { sessionDir: string }).sessionDir;
}

function eventsLines(dir: string): string[] {
  return readFileSync(path.join(dir, 'events.jsonl'), 'utf8')
    .split('\n')
    .filter((zeile) => zeile.trim() !== '');
}

describe('E2E: kompletter Audit-Fluss', () => {
  it('zeichnet eine Session auf, redigiert Secrets, erklärt und ist verifizierbar', async () => {
    // 1. session.start → neue Session
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'session.start',
          session_id: SESSION_ID,
          agent: { name: 'claude-code', version: '1.2.3', model: 'claude-sonnet-4' },
          cwd: '/tmp/projekt',
        }),
      ),
    ).toBe(0);
    expect(stdoutText(t)).toContain('Neue Session angelegt');
    const dir = sessionDir();
    expect(existsSync(path.join(dir, 'manifest.json'))).toBe(true);
    // Ordnerstruktur:
    for (const unterordner of ['diffs', 'snapshots', 'command-output', 'redaction-reports']) {
      expect(existsSync(path.join(dir, 'evidence', unterordner))).toBe(true);
    }

    // 2. prompt.user mit Fake-AWS-Key → MUSS redigiert werden
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'prompt.user',
          session_id: SESSION_ID,
          prompt: `Bitte deploye mit dem Key ${FAKE_AWS_KEY} auf Staging`,
        }),
      ),
    ).toBe(0);

    const eventsRoh = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(eventsRoh).not.toContain(FAKE_AWS_KEY);
    expect(eventsRoh).toContain('[REDACTED:aws-access-key-id]');
    expect(eventsRoh).toContain('"redaction.applied"');

    const redactions = readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8');
    expect(redactions).toContain('aws-access-key-id');
    expect(redactions).not.toContain(FAKE_AWS_KEY);
    // Redaktionsbericht als Evidence, ebenfalls ohne Secret:
    const berichte = readdirSync(path.join(dir, 'evidence', 'redaction-reports'));
    expect(berichte.length).toBe(1);

    // 3. tool.pre + tool.post (npm test) → Erklärung „Tests ausgeführt“
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'tool.pre',
          session_id: SESSION_ID,
          tool: {
            name: 'Bash',
            input: { command: 'npm test', description: 'Testsuite ausführen' },
          },
        }),
      ),
    ).toBe(0);
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'tool.post',
          session_id: SESSION_ID,
          duration_ms: 4821,
          tool: {
            name: 'Bash',
            input: { command: 'npm test', description: 'Testsuite ausführen' },
            response: { exit_code: 0, stdout_preview: 'Tests  12 passed (12)' },
          },
        }),
      ),
    ).toBe(0);

    const toolPost = JSON.parse(eventsLines(dir)[4] as string) as {
      event_type: string;
      explanation: { summary: string; basis: string[] };
      integrity: { event_hash: string };
    };
    expect(toolPost.event_type).toBe('tool.post');
    expect(toolPost.explanation.summary).toContain('Tests ausgeführt');
    expect(toolPost.explanation.summary).toContain('npm test');
    expect(toolPost.explanation.basis).toContain('tool_input.command');

    // 4. session.end → Session finalisiert (Manifest mit Datei-Hashes)
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({ event_type: 'session.end', session_id: SESSION_ID }),
      ),
    ).toBe(0);
    expect(stdoutText(t)).toContain('Session finalisiert');

    const manifest = JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8')) as {
      finalized_at: string | null;
      hash_chain: { valid: boolean | null; event_count: number };
      files: Record<string, string>;
    };
    expect(manifest.finalized_at).not.toBeNull();
    expect(manifest.hash_chain).toEqual({ valid: true, event_count: 6 });
    const dateiSchluessel = Object.keys(manifest.files).sort();
    // Die 5 Top-Level-Dateien MÜSSEN verankert sein …
    for (const top of [
      'events.jsonl',
      'hash-chain.jsonl',
      'policy-decisions.jsonl',
      'redactions.jsonl',
      'session.md',
    ]) {
      expect(dateiSchluessel, top).toContain(top);
    }
    // … und die Belege unter evidence/ (hier ein Redaktionsbericht) sind seit
    // dem Beleg-Anchoring ebenfalls per Datei-Hash verankert (tamper-evident).
    expect(dateiSchluessel.some((k) => k.startsWith('evidence/'))).toBe(true);

    // session.md liest sich als deutsche Timeline
    const md = readFileSync(path.join(dir, 'session.md'), 'utf8');
    expect(md).toContain('## Timeline');
    expect(md).toContain('User-Prompt eingereicht');
    expect(md).toContain('Tool ausgeführt: Bash');
    expect(md).toContain('Hash-Kette: gültig');
    expect(md).not.toContain(FAKE_AWS_KEY);

    // 5. sessions listet die Session
    t.stdoutLines.length = 0;
    expect(await run(t, ['sessions'])).toBe(0);
    expect(stdoutText(t)).toContain(SESSION_ID);
    expect(stdoutText(t)).toContain('abgeschlossen');
    expect(stdoutText(t)).toContain('gültig');

    // 6. report regeneriert session.md deterministisch + Kurzzusammenfassung
    t.stdoutLines.length = 0;
    expect(await run(t, ['report', SESSION_ID])).toBe(0);
    const report = stdoutText(t);
    expect(report).toContain('Events: 6');
    expect(report).toContain('Redaktionen: 1');
    expect(report).toContain('Hash-Kette: gültig');

    // 7. verify = gültig (auch NACH report: session.md ist deterministisch,
    //    die Manifest-Datei-Hashes müssen weiterhin stimmen)
    t.stdoutLines.length = 0;
    expect(await run(t, ['verify', SESSION_ID])).toBe(0);
    const verifyOut = stdoutText(t);
    expect(verifyOut).toContain('Hash-Kette: gültig');
    expect(verifyOut).toContain('Manifest-Datei-Hashes: gültig');
    expect(verifyOut).toContain('Ergebnis: GÜLTIG');

    // 8. Manipulation: eine Zeile in events.jsonl nachträglich ändern
    const zeilen = eventsLines(dir);
    const manipuliert = (zeilen[1] as string).replace(
      '[REDACTED:aws-access-key-id]',
      'GANZ-HARMLOS',
    );
    expect(manipuliert).not.toBe(zeilen[1]);
    const promptEventId = (JSON.parse(zeilen[1] as string) as { event_id: string }).event_id;
    zeilen[1] = manipuliert;
    writeFileSync(path.join(dir, 'events.jsonl'), `${zeilen.join('\n')}\n`, 'utf8');

    t.stdoutLines.length = 0;
    expect(await run(t, ['verify', SESSION_ID])).toBe(1);
    const kaputt = stdoutText(t);
    expect(kaputt).toContain('Hash-Kette: UNGÜLTIG');
    expect(kaputt).toContain(`Erste Bruchstelle: Index 1, Event ${promptEventId}`);
    expect(kaputt).toContain('Ergebnis: UNGÜLTIG');
  });

  it('setzt die Hash-Kette über getrennte CLI-Aufrufe hinweg lückenlos fort (Hook-Modell)', async () => {
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'chain1' }));
    await run(t, ['ingest'], JSON.stringify({ event_type: 'prompt.user', prompt: 'Hallo' }));
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.end' }));

    const dir = sessionDir();
    const zeilen = eventsLines(dir);
    expect(zeilen).toHaveLength(3);
    const erstes = JSON.parse(zeilen[0] as string) as {
      integrity: { event_hash: string };
    };
    const zweites = JSON.parse(zeilen[1] as string) as {
      integrity: { prev_event_hash: string };
      session: { session_id: string };
    };
    // Ohne resume würde das zweite Event wieder beim Genesis-Hash beginnen:
    expect(zweites.integrity.prev_event_hash).toBe(erstes.integrity.event_hash);
    expect(zweites.session.session_id).toBe('chain1');

    expect(await run(t, ['verify', 'chain1'])).toBe(0);
  });

  it('öffnet automatisch eine Session, wenn ohne session.start ingestet wird', async () => {
    expect(
      await run(
        t,
        ['ingest', '--workspace', 'Firma X'],
        JSON.stringify({
          event_type: 'tool.post',
          tool: { name: 'Bash', input: { command: 'ls -la' }, response: { exit_code: 0 } },
        }),
      ),
    ).toBe(0);
    expect(stdoutText(t)).toContain('Neue Session angelegt');
    // Workspace-Name wird wie im Audit Store bereinigt:
    const sessions = listSessions(t.root);
    expect(sessions).toHaveLength(1);
    expect(sessions[0]?.workspace).toBe('Firma-X');
  });
});

describe('E2E: Angriffstest Trailing-Truncation', () => {
  it('verify meldet eine finalisierte Session als UNGÜLTIG, wenn die letzten Zeilen BEIDER Dateien entfernt wurden', async () => {
    // Session mit brisantem letzten Tool-Event aufzeichnen und finalisieren.
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'trunc1' }));
    await run(
      t,
      ['ingest'],
      JSON.stringify({
        event_type: 'tool.post',
        session_id: 'trunc1',
        tool: { name: 'Bash', input: { command: 'rm -rf build/' }, response: { exit_code: 0 } },
      }),
    );
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.end', session_id: 'trunc1' }));
    const dir = sessionDir();
    expect(await run(t, ['verify', 'trunc1'])).toBe(0);

    // ANGRIFF: die letzten beiden Zeilen (tool.post + session.end) aus
    // events.jsonl UND hash-chain.jsonl entfernen — die Restkette bleibt in
    // sich konsistent, das brisante Event „verschwindet".
    for (const datei of ['events.jsonl', 'hash-chain.jsonl']) {
      const zeilen = readFileSync(path.join(dir, datei), 'utf8')
        .split('\n')
        .filter((zeile) => zeile.trim() !== '');
      writeFileSync(path.join(dir, datei), `${zeilen.slice(0, -2).join('\n')}\n`, 'utf8');
    }

    t.stdoutLines.length = 0;
    expect(await run(t, ['verify', 'trunc1'])).toBe(1);
    const ausgabe = stdoutText(t);
    // Die Teilzeile „Hash-Kette: gültig" darf NICHT mehr erscheinen:
    expect(ausgabe).not.toContain('Hash-Kette: gültig');
    expect(ausgabe).toContain('Hash-Kette: UNGÜLTIG');
    expect(ausgabe).toContain('Ergebnis: UNGÜLTIG');
  });
});

describe('E2E: Angriffstest Finalized→Open-Downgrade', () => {
  it('verify meldet UNGÜLTIG, wenn finalized_at genullt und beide Dateien gekürzt wurden', async () => {
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'down1' }));
    await run(
      t,
      ['ingest'],
      JSON.stringify({
        event_type: 'tool.post',
        session_id: 'down1',
        tool: { name: 'Bash', input: { command: 'rm -rf /' }, response: { exit_code: 0 } },
      }),
    );
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.end', session_id: 'down1' }));
    const dir = sessionDir();
    expect(await run(t, ['verify', 'down1'])).toBe(0);

    // ANGRIFF: finalized_at=null (Downgrade auf „offen") + die letzten beiden
    // Zeilen beider JSONL-Dateien entfernen — event_count-, session.end- und
    // Datei-Hash-Prüfung würden ohne Downgrade-Erkennung übersprungen.
    const manifestPfad = path.join(dir, 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPfad, 'utf8')) as {
      finalized_at: string | null;
    };
    manifest.finalized_at = null;
    writeFileSync(manifestPfad, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    for (const datei of ['events.jsonl', 'hash-chain.jsonl']) {
      const zeilen = readFileSync(path.join(dir, datei), 'utf8')
        .split('\n')
        .filter((zeile) => zeile.trim() !== '');
      writeFileSync(path.join(dir, datei), `${zeilen.slice(0, -2).join('\n')}\n`, 'utf8');
    }

    t.stdoutLines.length = 0;
    expect(await run(t, ['verify', 'down1'])).toBe(1);
    const ausgabe = stdoutText(t);
    expect(ausgabe).toContain('Ergebnis: UNGÜLTIG');
    expect(ausgabe).toContain('Downgrade');
  });
});

describe('E2E: Angriffstest Manifest-Session-ID-Austausch', () => {
  it('verify meldet UNGÜLTIG, wenn manifest.session.session_id nachträglich geändert wird (events.jsonl unangetastet)', async () => {
    // Regression: finalisierte Session anlegen, NUR
    // manifest.session.session_id ändern → verify darf NICHT mehr GÜLTIG melden.
    await run(
      t,
      ['ingest'],
      JSON.stringify({ event_type: 'session.start', session_id: 'bindE2E' }),
    );
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.end', session_id: 'bindE2E' }));
    const dir = sessionDir();
    expect(await run(t, ['verify', 'bindE2E'])).toBe(0);

    const manifestPfad = path.join(dir, 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPfad, 'utf8')) as {
      session: { session_id: string };
    };
    manifest.session.session_id = 'fremde-session';
    writeFileSync(manifestPfad, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

    t.stdoutLines.length = 0;
    // verify per Session-Ordner aufrufen (die ID im Manifest ist ja gefälscht):
    expect(await run(t, ['verify', dir])).toBe(1);
    const ausgabe = stdoutText(t);
    expect(ausgabe).toContain('Ergebnis: UNGÜLTIG');
    expect(ausgabe).toContain('session.session_id');
  });
});

describe('E2E: Angriffstest: Secrets in Metadatenfeldern', () => {
  it('redigiert Secrets in git.*, turn_id und agent.model: nichts landet im Klartext', async () => {
    const SID = 'meta-leak-1';
    const GH_TOKEN = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const MODEL_SECRET = 'sk-ant-api03-MODELFIELDSECRETXYZ1234567890ABCDEFGH';
    const TURN_SECRET = 'AKIAZZ2LEAKINTURNID9';

    // session.start
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({ event_type: 'session.start', session_id: SID, cwd: '/tmp/projekt' }),
      ),
    ).toBe(0);
    const dir = sessionDir();

    // tool.post mit Secrets ausschließlich in Metadatenfeldern
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'tool.post',
          session_id: SID,
          turn_id: TURN_SECRET,
          agent: { name: 'claude-code', version: '1.0', model: MODEL_SECRET },
          git: {
            repo_root: '/tmp/projekt',
            branch: GH_TOKEN,
            head_before: JWT,
            head_after: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0',
            diff_ref: 'evidence/diffs/x.diff',
          },
          tool: { name: 'Bash', input: { command: 'git status' } },
        }),
      ),
    ).toBe(0);

    // KEIN Secret darf im gesamten Session-Ordner im Klartext liegen:
    expect(await run(t, ['report', dir])).toBe(0);
    for (const datei of ['events.jsonl', 'session.md', 'redactions.jsonl', 'manifest.json']) {
      const pfad = path.join(dir, datei);
      if (!existsSync(pfad)) continue;
      const inhalt = readFileSync(pfad, 'utf8');
      for (const secret of [GH_TOKEN, JWT, MODEL_SECRET, TURN_SECRET]) {
        expect(inhalt, `${datei} enthält Secret im Klartext`).not.toContain(secret);
      }
    }

    // Ein echter 40-stelliger Git-SHA (kein Secret) bleibt als Metadatum erhalten:
    const events = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(events).toContain('a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0');
    // Und die Funde sind in redactions.jsonl protokolliert (ohne das Secret selbst):
    const redactions = readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8');
    expect(redactions).toContain('$.git.branch');
    expect(redactions).toContain('$.agent.model');
    for (const secret of [GH_TOKEN, JWT, MODEL_SECRET, TURN_SECRET]) {
      expect(redactions).not.toContain(secret);
    }
  });
});
