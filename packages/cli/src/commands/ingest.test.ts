/**
 * Tests für `auditwall ingest`: Redaktionsmodi (1/2/3), Fehlerfälle,
 * Session-Auflösung. Alle Pfade laufen gegen ein temporäres AUDITWALL_HOME.
 */

import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions } from '@auditwall/audit-store';
import { decryptRawText, readVaultBlob } from '@auditwall/redactor';

import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from '../testing/helpers.js';

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

/** Setzt den Redaktionsmodus in der globalen config.json. */
async function setzeRedaktionsmodus(modus: 1 | 2 | 3): Promise<void> {
  // Erst anlegen lassen (doctor legt Konfiguration + Schlüssel an) …
  await run(t, ['doctor']);
  const configPfad = path.join(t.root, '.auditwall', 'config.json');
  const config = JSON.parse(readFileSync(configPfad, 'utf8')) as Record<string, unknown>;
  config['redaction_mode'] = modus;
  writeFileSync(configPfad, `${JSON.stringify(config, null, 2)}\n`, 'utf8');
  t.stdoutLines.length = 0;
}

function ersteSessionDir(): string {
  const sessions = listSessions(t.root);
  expect(sessions).toHaveLength(1);
  return (sessions[0] as { sessionDir: string }).sessionDir;
}

/** Erzeugt die Timeline der laufenden Sitzung und liefert ihren Text. */
async function timeline(dir: string): Promise<string> {
  expect(await run(t, ['report', dir])).toBe(0);
  const text = readFileSync(path.join(dir, 'session.md'), 'utf8');
  expect(text).toContain('## Timeline');
  return text;
}

describe('ingest: Eingabefehler (Exit 2)', () => {
  it('lehnt leere Eingabe ab', async () => {
    expect(await run(t, ['ingest'], '')).toBe(2);
    expect(stderrText(t)).toContain('Kein Event auf stdin');
  });

  it('lehnt ungültiges JSON ab', async () => {
    expect(await run(t, ['ingest'], 'das ist kein json')).toBe(2);
    expect(stderrText(t)).toContain('kein gültiges JSON');
  });

  it('lehnt unbekannte event_types ab', async () => {
    expect(await run(t, ['ingest'], JSON.stringify({ event_type: 'kaffee.pause' }))).toBe(2);
    expect(stderrText(t)).toContain('unbekannter event_type');
  });

  it('lehnt prompt bei falschem event_type ab', async () => {
    expect(
      await run(t, ['ingest'], JSON.stringify({ event_type: 'tool.post', prompt: 'hi' })),
    ).toBe(2);
    expect(stderrText(t)).toContain('prompt.user');
  });
});

describe('ingest: Redaktionsmodus 1 (Minimal)', () => {
  it('ersetzt Inhalte durch den Nicht-erfasst-Platzhalter', async () => {
    await setzeRedaktionsmodus(1);
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'prompt.user',
          session_id: 'min1',
          prompt: 'Streng geheimer Prompt-Inhalt',
        }),
      ),
    ).toBe(0);
    const events = readFileSync(path.join(ersteSessionDir(), 'events.jsonl'), 'utf8');
    expect(events).not.toContain('Streng geheimer Prompt-Inhalt');
    expect(events).toContain('[NICHT ERFASST: Redaktionsmodus 1]');
  });
});

describe('ingest: Redaktionsmodus 3 (Vollbeleg)', () => {
  it('bricht ohne Passphrase mit deutschem Fehler ab (keine Rohdaten ohne Vault)', async () => {
    await setzeRedaktionsmodus(3);
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({ event_type: 'prompt.user', session_id: 'v1', prompt: 'geheim' }),
      ),
    ).toBe(2);
    expect(stderrText(t)).toContain('AUDITWALL_PASSPHRASE');
  });

  it('legt mit Passphrase einen verschlüsselten Rohdaten-Vault an', async () => {
    await setzeRedaktionsmodus(3);
    t.ctx.env['AUDITWALL_PASSPHRASE'] = 'lokale-test-passphrase';
    const geheim = 'AKIAABCDEFGHIJKLMNOP';
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'prompt.user',
          session_id: 'v2',
          prompt: `Key: ${geheim}`,
        }),
      ),
    ).toBe(0);
    expect(stdoutText(t)).toContain('Rohdaten verschlüsselt abgelegt');

    const dir = ersteSessionDir();
    // Redigierte Sicht enthält das Secret NICHT:
    expect(readFileSync(path.join(dir, 'events.jsonl'), 'utf8')).not.toContain(geheim);
    // Vault existiert, ist verschlüsselt und NUR mit Passphrase lesbar:
    const vaultDir = path.join(dir, 'evidence', 'snapshots', 'raw-vault');
    const dateien = readdirSync(vaultDir);
    expect(dateien).toHaveLength(1);
    const vaultPfad = path.join(vaultDir, dateien[0] as string);
    expect(readFileSync(vaultPfad, 'utf8')).not.toContain(geheim);
    const blob = readVaultBlob(vaultPfad);
    expect(decryptRawText(blob, 'lokale-test-passphrase')).toContain(geheim);
    expect(() => decryptRawText(blob, 'falsche-passphrase')).toThrowError(/Passphrase/);
  });
});

describe('ingest: Session-Auflösung', () => {
  it('hängt mit --session an die passende offene Session an', async () => {
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'a1' }));
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'b2' }));
    expect(
      await run(
        t,
        ['ingest', '--session', 'a1'],
        JSON.stringify({ event_type: 'prompt.user', prompt: 'für a1' }),
      ),
    ).toBe(0);

    const sessions = listSessions(t.root);
    expect(sessions).toHaveLength(2);
    const a1 = sessions.find((s) => s.manifest?.session.session_id === 'a1');
    const b2 = sessions.find((s) => s.manifest?.session.session_id === 'b2');
    const a1Events = readFileSync(path.join(a1?.sessionDir ?? '', 'events.jsonl'), 'utf8');
    const b2Events = readFileSync(path.join(b2?.sessionDir ?? '', 'events.jsonl'), 'utf8');
    expect(a1Events).toContain('für a1');
    expect(b2Events).not.toContain('für a1');
  });

  it('übernimmt Agent-Angaben aus dem Manifest, wenn das Event keine liefert', async () => {
    await run(
      t,
      ['ingest'],
      JSON.stringify({
        event_type: 'session.start',
        session_id: 's1',
        agent: { name: 'claude-code', version: '2.0', model: 'sonnet' },
      }),
    );
    await run(t, ['ingest'], JSON.stringify({ event_type: 'prompt.user', prompt: 'hi' }));
    const dir = ersteSessionDir();
    const zeilen = readFileSync(path.join(dir, 'events.jsonl'), 'utf8')
      .split('\n')
      .filter((z) => z.trim() !== '');
    const zweites = JSON.parse(zeilen[1] as string) as { agent: { name: string } };
    expect(zweites.agent.name).toBe('claude-code');
  });

  it('speichert git-Kontext und risk-Angaben aus dem Rohevent', async () => {
    await run(
      t,
      ['ingest'],
      JSON.stringify({
        event_type: 'tool.post',
        session_id: 'g1',
        tool: { name: 'Bash', input: { command: 'git push' }, response: { exit_code: 0 } },
        git: { repo_root: '/tmp/projekt', branch: 'main', head_before: 'aaa', head_after: 'bbb' },
        risk: { score: 5, level: 'medium', signals: ['git-push'] },
      }),
    );
    const dir = ersteSessionDir();
    const zeilen = readFileSync(path.join(dir, 'events.jsonl'), 'utf8')
      .split('\n')
      .filter((z) => z.trim() !== '');
    const event = JSON.parse(zeilen[0] as string) as {
      git: { branch: string; diff_ref: string };
      risk: { level: string };
      explanation: { summary: string };
    };
    expect(event.git.branch).toBe('main');
    expect(event.git.diff_ref).toBe('');
    expect(event.risk.level).toBe('medium');
    expect(event.explanation.summary).toContain('git push');
    // session.md markiert erhöhtes Risiko:
    expect(await timeline(dir)).toContain('Risiko: mittel');
  });
});

describe('ingest: assistant.message', () => {
  it('redigiert Secrets auch in sichtbaren Assistant-Antworten', async () => {
    const geheim = 'ghp_ABCDEFGHIJKLMNOPQRST123456';
    await run(
      t,
      ['ingest'],
      JSON.stringify({
        event_type: 'assistant.message',
        session_id: 'm1',
        message: { text: `Ich habe den Token ${geheim} gefunden.` },
      }),
    );
    const dir = ersteSessionDir();
    const events = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(events).not.toContain(geheim);
    expect(events).toContain('[REDACTED:github-token]');
    expect(existsSync(path.join(dir, 'redactions.jsonl'))).toBe(true);
    expect(readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8')).toContain('github-token');
  });
});

describe('kurze Passwörter und zusammengesetzte Namen', () => {
  it('hält kein Passwort fest und lässt den Rest des Befehls lesbar', async () => {
    const befehl =
      'mysql -u root -pgeheim shop < docs/ADAPTER-ABDECKUNG-2026-12-26_Entwurf-Fassung3.sql';
    await run(
      t,
      ['ingest'],
      JSON.stringify({
        event_type: 'tool.post',
        session_id: 'kurz1',
        tool: {
          name: 'Bash',
          input: { command: befehl, env: { DB_PASSWORD: 'geheim' } },
          response: { exit_code: 0, stdout: 'config:\n  password: geheim\n' },
        },
      }),
    );
    const dir = ersteSessionDir();
    await timeline(dir);
    for (const datei of ['events.jsonl', 'session.md', 'redactions.jsonl']) {
      expect(readFileSync(path.join(dir, datei), 'utf8'), datei).not.toContain('geheim');
    }
    const events = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(events).toContain(befehl.replace('geheim', '[REDACTED:cli-short-option]'));
    const redactions = readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8');
    expect(redactions).toContain('cli-short-option');
    expect(redactions).not.toContain('high-entropy');
  });
});

describe('ingest: risk.signals werden redigiert (Angriffstest)', () => {
  it('lässt Secrets in risk.signals nicht in events.jsonl oder session.md durch', async () => {
    const geheim = 'AKIAIOSFODNN7EXAMPLE';
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'tool.post',
          session_id: 'sig1',
          tool: { name: 'Bash', input: { command: 'npm test' }, response: { exit_code: 0 } },
          risk: { score: 8, level: 'high', signals: [`secret-in-output:${geheim}`, 'git-push'] },
        }),
      ),
    ).toBe(0);
    const dir = ersteSessionDir();
    const events = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(events).not.toContain(geheim);
    expect(events).toContain('secret-in-output:[REDACTED:aws-access-key-id]');
    // Harmlose Signale bleiben unverändert:
    expect(events).toContain('git-push');
    // Fund landet in redactions.jsonl mit signals-Fundstelle:
    const redactions = readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8');
    expect(redactions).toContain('aws-access-key-id');
    expect(redactions).toContain('$.risk.signals[0]');
    expect(redactions).not.toContain(geheim);
    // Auch die menschenlesbare session.md ist secretfrei:
    expect(await timeline(dir)).not.toContain(geheim);
  });
});

describe('ingest: Nachzügler nach finalisierter Session', () => {
  it('lehnt Events für eine bereits finalisierte Session mit deutschem Fehler ab (Exit 2)', async () => {
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'fin1' }));
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.end', session_id: 'fin1' }));
    t.stderrLines.length = 0;

    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({ event_type: 'prompt.user', session_id: 'fin1', prompt: 'Nachzügler' }),
      ),
    ).toBe(2);
    expect(stderrText(t)).toContain('bereits finalisiert');
    expect(stderrText(t)).toContain('fin1');
    // Es wurde KEINE zweite Session mit derselben ID angelegt:
    expect(listSessions(t.root)).toHaveLength(1);
  });

  it('legt ohne Session-ID-Bezug weiterhin automatisch eine neue Session an', async () => {
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'fin2' }));
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.end', session_id: 'fin2' }));
    t.stdoutLines.length = 0;

    expect(
      await run(t, ['ingest'], JSON.stringify({ event_type: 'prompt.user', prompt: 'neu' })),
    ).toBe(0);
    expect(stdoutText(t)).toContain('Neue Session angelegt');
    expect(listSessions(t.root)).toHaveLength(2);
  });
});

describe('ingest: Schlüsselkontext-Redaktion (Angriffstest sensibler Key)', () => {
  it('redigiert Werte sensibler JSON-Keys (AWS_SECRET_ACCESS_KEY) end-to-end', async () => {
    // Pfad-artiger Wert: Der kontextfreie Scanner würde ihn als Dateipfad
    // verwerfen — der Schlüsselkontext MUSS ihn trotzdem redigieren.
    const geheim = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYzKx91';
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'tool.post',
          session_id: 'leak1',
          tool: {
            name: 'Bash',
            input: { command: 'env' },
            response: { env: { AWS_SECRET_ACCESS_KEY: geheim } },
          },
        }),
      ),
    ).toBe(0);
    const dir = ersteSessionDir();
    expect(readFileSync(path.join(dir, 'events.jsonl'), 'utf8')).not.toContain(geheim);
    expect(readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8')).not.toContain(geheim);
    expect(await timeline(dir)).not.toContain(geheim);
    expect(readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8')).toContain(
      'sensitive-key-value',
    );
  });

  it('redigiert Secrets, die als JSON-KEY auftauchen, end-to-end', async () => {
    const keySecret = 'sk-ant-api03-Zx9qW3eR7tY2uI5oP8aS0dF6g';
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'tool.post',
          session_id: 'leak2',
          tool: {
            name: 'Bash',
            input: { command: 'cat keys.json' },
            response: { [keySecret]: 'aktiv' },
          },
        }),
      ),
    ).toBe(0);
    const dir = ersteSessionDir();
    expect(readFileSync(path.join(dir, 'events.jsonl'), 'utf8')).not.toContain(keySecret);
    expect(readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8')).not.toContain(keySecret);
  });
});

describe('ingest: kontextfreier Secret-Leak (Angriffstest, kanonischer AWS Secret Access Key)', () => {
  // Der kanonische AWS Secret Access Key aus der AWS-Doku: sieht mit seinen
  // 2 Slashes und kurzen Segmenten wie ein Dateipfad aus — die alte
  // Pfad-Ausnahme schaltete genau dadurch die Redaktion ab.
  const geheim = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';

  it('lässt den Wert weder über risk.signals noch über blanken stdout in die Akte (End-to-End)', async () => {
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'tool.post',
          session_id: 'ctxfrei1',
          tool: {
            name: 'Bash',
            input: { command: 'aws sts get-session-token' },
            // (b) blanker stdout OHNE Zuweisungs-/Schlüsselkontext:
            response: { stdout: `SecretAccessKey ausgegeben: ${geheim} ok`, exit_code: 0 },
          },
          // (a) risk.signals mit reinem Secret-WERT (nicht AKIA-Form):
          risk: { score: 9, level: 'high', signals: [`leak:${geheim}`] },
        }),
      ),
    ).toBe(0);
    const dir = ersteSessionDir();
    const events = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(events).not.toContain(geheim);
    expect(await timeline(dir)).not.toContain(geheim);
    const redactions = readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8');
    expect(redactions).not.toContain(geheim);
    // Beide Fundstellen sind protokolliert (stdout + risk.signals):
    expect(redactions).toContain('high-entropy');
    expect(redactions).toContain('$.risk.signals[0]');
  });
});

describe('ingest: Passwort mit Satzzeichen & Homoglyph-Key (Angriffstests)', () => {
  it('redigiert ein @-Passwort unter einem NICHT-sensiblen Key (output) end-to-end', async () => {
    // Repro: `@` liegt außerhalb der alten
    // High-Entropy-Zeichenklasse und zerteilte den Wert in Fragmente < 20
    // Zeichen — der Wert landete im Klartext in events.jsonl/session.md.
    const geheim = 'sup3rS3cr3tP@ssw0rdValue123';
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'tool.post',
          session_id: 'punct1',
          tool: {
            name: 'Bash',
            input: { command: 'cat notiz.txt' },
            response: { output: geheim, exit_code: 0 },
          },
        }),
      ),
    ).toBe(0);
    const dir = ersteSessionDir();
    expect(readFileSync(path.join(dir, 'events.jsonl'), 'utf8')).not.toContain(geheim);
    expect(await timeline(dir)).not.toContain(geheim);
    const redactions = readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8');
    expect(redactions).not.toContain(geheim);
    expect(redactions).toContain('high-entropy-symbol');
  });

  it('redigiert den Wert unter einem Homoglyph-Key (kyrillisches а in pаssword) end-to-end', async () => {
    // isSensitiveKeyName ließ sich mit einem einzigen kyrillischen `а`
    // aushebeln (Segmente "p"/"ssword" matchen nicht) — Mischschrift-Keys
    // gelten jetzt konservativ als sensibel.
    const geheim = 'Zx9qW3eR7tY2uI5oP8aS0dF6gH1jK4lM';
    expect(
      await run(
        t,
        ['ingest'],
        JSON.stringify({
          event_type: 'tool.post',
          session_id: 'homo1',
          tool: {
            name: 'Bash',
            input: { command: 'cat config.json' },
            response: { pаssword: geheim },
          },
        }),
      ),
    ).toBe(0);
    const dir = ersteSessionDir();
    expect(readFileSync(path.join(dir, 'events.jsonl'), 'utf8')).not.toContain(geheim);
    const redactions = readFileSync(path.join(dir, 'redactions.jsonl'), 'utf8');
    expect(redactions).not.toContain(geheim);
    expect(redactions).toContain('sensitive-key-value');
  });
});
