#!/usr/bin/env node
/**
 * AuditWall: Demo-Session (offline, ohne Fremdpakete, deterministisch)
 * =============================================================
 *
 * Erzeugt über die ECHTEN Bibliotheken (die gebauten dist-Ordner unter
 * packages/) eine realistische Beispiel-Audit-Session in einem temporären
 * AUDITWALL_HOME, exportiert ein signiertes Audit-Pack und legt die Belege
 * (Beleg-Ansicht, Timeline, Management-Report, Readiness, verify-Ausgabe) in
 * einem Ausgabeordner ab — als Referenz für README-Screenshots und Doku.
 *
 * Vollständig LOKAL/OFFLINE: kein Netzwerk, kein Port. Deterministisch für die
 * beleg-/dokurelevanten, MENSCHENLESBAREN Artefakte:
 *   - Eine fest verdrahtete Uhr (globalThis.Date wird auf eine feste, pro
 *     Ereignis gesetzte Zeit fixiert) ⇒ stabile Zeitstempel.
 *   - Ein fester Rechnername ⇒ gleiches Pseudonym auf jedem Rechner.
 *   - Ein fest eingebettetes DEMO-Schlüsselpaar ⇒ stabiler Fingerprint.
 *   So sind `session.md`, `management-report.html` und `readiness.md`
 *   bytegleich reproduzierbar. Die Beleg-Ansicht ist NICHT bytegleich (sie
 *   enthält ULID-Event-IDs und die daraus abgeleiteten Hashes, siehe unten).
 *
 * Grenze (siehe docs/REPRODUZIERBARKEIT.md): Event-IDs sind ULIDs mit einem
 * 80-Bit-Zufallsanteil. Die daraus abgeleiteten Event-Hashes und damit die
 * Bytes des Audit-Pack-ZIPs variieren deshalb pro Lauf — das Pack ist trotzdem
 * gültig signiert und prüfbar. Die Kennungen in der Beleg-Ansicht sind echt,
 * aber pro Lauf verschieden.
 *
 * Das eingebettete Schlüsselpaar ist ein reines DEMO-Paar — es hat keinerlei
 * Sicherheitsfunktion und ist NICHT für echte Audit-Packs oder Releases gedacht.
 *
 * Aufruf:
 *   node scripts/demo-session.mjs [--out <ordner>] [--keep-home] [--quiet]
 *
 *   --out <ordner>   Zielordner für die Beleg-/Report-Artefakte
 *                    (Default: <repo>/demo-output).
 *   --keep-home      Das temporäre AUDITWALL_HOME nicht löschen (zum Stöbern).
 *   --quiet          Nur das Nötigste ausgeben.
 *
 * Voraussetzung: `npm run build` wurde ausgeführt (die dist/-Ordner existieren).
 */

import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const HIER = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HIER, '..');

// --- Fester Rechnername: die Belege hängen sonst vom Rechner ab ---------------
os.hostname = () => 'demo-rechner';

// --- Fest eingebettetes DEMO-Schlüsselpaar (KEINE Sicherheitsfunktion) --------
const DEMO_PRIVATE_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIGYKPPMhJRx0SfM5m+pBsW36plROsswcQedRfEUElovk
-----END PRIVATE KEY-----
`;
const DEMO_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAB/17wIIqds/7G5ZHlokT5KN5vTPiVYxlTqfnWSJ8+OU=
-----END PUBLIC KEY-----
`;

// --- Deterministische Uhr -----------------------------------------------------
const RealDate = Date;
let NOW = RealDate.parse('2026-05-04T09:00:00.000Z');
class FesteUhr extends RealDate {
  constructor(...args) {
    if (args.length === 0) {
      super(NOW);
    } else {
      super(...args);
    }
  }
  static now() {
    return NOW;
  }
}
globalThis.Date = FesteUhr;
function setzeZeit(iso) {
  NOW = RealDate.parse(iso);
}

// --- Argumente ----------------------------------------------------------------
function parseArgumente(argv) {
  const args = { out: path.join(REPO, 'demo-output'), keepHome: false, quiet: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--out') {
      const wert = argv[(i += 1)];
      if (wert === undefined) {
        process.stderr.write('Fehler: --out benötigt einen Pfad.\n');
        process.exit(2);
      }
      args.out = path.resolve(wert);
    } else if (a === '--keep-home') {
      args.keepHome = true;
    } else if (a === '--quiet') {
      args.quiet = true;
    } else if (a === '--help' || a === '-h') {
      process.stdout.write(
        'Aufruf: node scripts/demo-session.mjs [--out <ordner>] [--keep-home] [--quiet]\n',
      );
      process.exit(0);
    } else {
      process.stderr.write(`Fehler: Unbekannte Option »${a}«.\n`);
      process.exit(2);
    }
  }
  return args;
}

// --- dist laden ---------------------------------------------------------------
async function ladeLibs() {
  const cliPfad = path.join(REPO, 'packages/cli/dist/index.js');
  const storePfad = path.join(REPO, 'packages/audit-store/dist/index.js');
  if (!existsSync(cliPfad) || !existsSync(storePfad)) {
    process.stderr.write(
      'Fehler: Die gebauten Bibliotheken fehlen (packages/*/dist). ' +
        'Bitte zuerst »npm run build« ausführen.\n',
    );
    process.exit(2);
  }
  const cli = await import(cliPfad);
  const store = await import(storePfad);
  return { cli, store };
}

// --- Das Demo-Drehbuch (feste Zeiten, redigierter Fake-Key im Prompt) ---------
const FAKE_KEY = 'AKIAABCDEFGHIJKLMNOP';
const SESSION_ID = 'demo-2026-05-04-01';
const DREHBUCH = [
  [
    '2026-05-04T09:00:00.000Z',
    {
      event_type: 'session.start',
      session_id: SESSION_ID,
      agent: { name: 'claude-code', version: '1.2.3', model: 'claude-opus-4' },
      cwd: '/home/dev/projekt-shop',
      observed_at: '2026-05-04T09:00:00.000Z',
    },
  ],
  [
    '2026-05-04T09:00:05.000Z',
    {
      event_type: 'prompt.user',
      session_id: SESSION_ID,
      prompt:
        `Bitte richte die CI ein und räume den Build-Ordner auf. ` +
        `Der Deploy-Key ist ${FAKE_KEY}: nutze ihn nur, falls nötig.`,
      observed_at: '2026-05-04T09:00:05.000Z',
    },
  ],
  [
    '2026-05-04T09:00:12.000Z',
    {
      event_type: 'tool.post',
      session_id: SESSION_ID,
      duration_ms: 132,
      tool: {
        name: 'Bash',
        input: { command: 'rm -rf build/', description: 'Build-Ordner leeren' },
        response: { exit_code: 0, stdout_preview: '' },
      },
      risk: { score: 55, level: 'medium', signals: ['destruktives-kommando:rm-rf'] },
      observed_at: '2026-05-04T09:00:12.000Z',
    },
  ],
  [
    '2026-05-04T09:00:20.000Z',
    {
      event_type: 'tool.post',
      session_id: SESSION_ID,
      duration_ms: 4821,
      tool: {
        name: 'Bash',
        input: { command: 'npm test', description: 'Testsuite ausführen' },
        response: { exit_code: 0, stdout_preview: 'Test Files 3 passed (3)\nTests 12 passed (12)' },
      },
      observed_at: '2026-05-04T09:00:20.000Z',
    },
  ],
  [
    '2026-05-04T09:00:25.000Z',
    {
      event_type: 'assistant.message',
      session_id: SESSION_ID,
      message:
        'Ich habe den Build-Ordner geleert und die Testsuite ausgeführt: alle 12 Tests sind grün.',
      observed_at: '2026-05-04T09:00:25.000Z',
    },
  ],
  [
    '2026-05-04T09:00:30.000Z',
    { event_type: 'session.end', session_id: SESSION_ID, observed_at: '2026-05-04T09:00:30.000Z' },
  ],
];

// --- Kleine Helfer für die Beleg-Ansicht --------------------------------------
function jsonlLesen(pfad) {
  return readFileSync(pfad, 'utf8')
    .split('\n')
    .filter((z) => z.trim() !== '')
    .map((z) => JSON.parse(z));
}

const RISIKO_LABEL = {
  none: 'kein',
  low: 'niedrig',
  medium: 'mittel',
  high: 'hoch',
  critical: 'kritisch',
};

/**
 * Rendert eine „Beleg-Ansicht" für EIN Ereignis als Markdown —
 * genau die Felder, die die Desktop-App im Detail zeigt: beobachtbare Handlung,
 * Erklärung samt Belegquellen, Risiko und Integritätsanker.
 */
function belegAnsichtMarkdown(event) {
  const z = [];
  z.push('# Beleg-Ansicht (Beispiel)');
  z.push('');
  z.push(
    '> Beispielhafte Detailansicht eines einzelnen Ereignisses, wie die ' +
      'AuditWall-Desktop-App sie zeigt. Erzeugt aus echten ' +
      'Belegen durch `scripts/demo-session.mjs`.',
  );
  z.push('');
  z.push('| Feld | Wert |');
  z.push('| --- | --- |');
  z.push(`| Ereignistyp | \`${event.event_type}\` |`);
  z.push(`| Zeitpunkt (UTC) | ${event.time.observed_at} |`);
  if (typeof event.time.duration_ms === 'number') {
    z.push(`| Dauer | ${event.time.duration_ms} ms |`);
  }
  if (event.tool !== undefined) {
    z.push(`| Tool | ${event.tool.name} |`);
    const cmd = event.tool.input_redacted?.command;
    if (typeof cmd === 'string') {
      z.push(`| Kommando (redigiert) | \`${cmd}\` |`);
    }
    const exit = event.tool.response_redacted?.exit_code;
    if (typeof exit === 'number') {
      z.push(`| Exit-Code | ${exit} |`);
    }
  }
  z.push(
    `| Risiko | ${RISIKO_LABEL[event.risk.level] ?? event.risk.level} (Score ${event.risk.score}) |`,
  );
  if (event.risk.signals.length > 0) {
    z.push(`| Risiko-Signale | ${event.risk.signals.join(', ')} |`);
  }
  z.push('');
  z.push('## Erklärung (deterministisch, regelbasiert)');
  z.push('');
  z.push(`${event.explanation.summary}`);
  z.push('');
  z.push(`**Belegquellen:** ${event.explanation.basis.join(', ')}`);
  z.push('');
  z.push('## Integrität (Hash-Kette)');
  z.push('');
  z.push('> Hinweis: `event_id` (ULID) und die daraus folgenden Hashes tragen');
  z.push('> einen Zufallsanteil und variieren pro Lauf.');
  z.push('');
  z.push('| Feld | Wert |');
  z.push('| --- | --- |');
  z.push(`| event_id | \`${event.event_id}\` |`);
  z.push(`| event_hash | \`${event.integrity.event_hash}\` |`);
  z.push(`| prev_event_hash | \`${event.integrity.prev_event_hash}\` |`);
  z.push('');
  z.push('---');
  z.push('');
  z.push(
    '_Erstellt lokal durch AuditWall. Es wurden keine Daten übertragen. Die ' +
      'Akte zeigt beobachtbare Handlungen. Die internen Gedanken des Modells zeigt ' +
      'sie nicht._',
  );
  z.push('');
  return z.join('\n');
}

async function main() {
  const args = parseArgumente(process.argv.slice(2));
  const log = (msg) => {
    if (!args.quiet) process.stdout.write(`${msg}\n`);
  };
  const { cli, store } = await ladeLibs();

  // Temporäres AUDITWALL_HOME mit fest eingebettetem DEMO-Schlüssel.
  const home = mkdtempSync(path.join(os.tmpdir(), 'auditwall-demo-home-'));
  const cfgDir = path.join(home, '.auditwall');
  mkdirSync(cfgDir, { recursive: true });
  writeFileSync(path.join(cfgDir, 'public-key.pem'), DEMO_PUBLIC_KEY_PEM);
  writeFileSync(path.join(cfgDir, 'private-key.pem'), DEMO_PRIVATE_KEY_PEM, { mode: 0o600 });

  const runCli = async (argv, stdin = '') => {
    const out = [];
    const err = [];
    const code = await cli.runCli(argv, {
      env: { ...process.env, AUDITWALL_HOME: home },
      cwd: '/home/dev/projekt-shop',
      out: (l) => out.push(l),
      err: (l) => err.push(l),
      readStdin: async () => stdin,
    });
    return { code, out: out.join('\n'), err: err.join('\n') };
  };

  // 1. Session Ereignis für Ereignis aufzeichnen (feste Uhr pro Ereignis).
  for (const [zeit, ereignis] of DREHBUCH) {
    setzeZeit(zeit);
    const r = await runCli(['ingest'], JSON.stringify(ereignis));
    if (r.code !== 0) {
      process.stderr.write(`Fehler beim Ingest (${ereignis.event_type}): ${r.err}\n`);
      process.exit(1);
    }
  }

  const sessions = store.listSessions(home);
  const sessionDir = sessions[sessions.length - 1].sessionDir;

  // 2. Prüfen, exportieren (Pack + Report + SIEM), Readiness erzeugen.
  setzeZeit('2026-05-04T09:05:00.000Z');
  const outDir = args.out;
  mkdirSync(outDir, { recursive: true });
  const packPfad = path.join(outDir, 'auditwall-audit-pack.zip');

  const verify = await runCli(['verify', SESSION_ID]);
  const exportR = await runCli(['export', SESSION_ID, '--out', packPfad, '--report', '--siem']);
  setzeZeit('2026-05-04T09:05:10.000Z');
  const readiness = await runCli([
    'readiness',
    'default',
    '--html',
    '--out',
    path.join(outDir, 'readiness.md'),
  ]);
  const sessionsOut = await runCli(['sessions']);

  for (const [name, r] of [
    ['verify', verify],
    ['export', exportR],
    ['readiness', readiness],
    ['sessions', sessionsOut],
  ]) {
    if (r.code !== 0) {
      process.stderr.write(`Fehler bei »${name}«: ${r.err}\n`);
      process.exit(1);
    }
  }

  // 3. Menschenlesbare Belege in den Ausgabeordner kopieren/rendern.
  cpSync(path.join(sessionDir, 'session.md'), path.join(outDir, 'session.md'));
  cpSync(path.join(sessionDir, 'events.jsonl'), path.join(outDir, 'events.jsonl'));

  const events = jsonlLesen(path.join(sessionDir, 'events.jsonl'));
  // Für die Beleg-Ansicht das riskante rm-rf-Ereignis wählen (aussagekräftig).
  const belegEvent =
    events.find((e) => e.risk?.level === 'medium') ??
    events.find((e) => e.event_type === 'tool.post') ??
    events[0];
  writeFileSync(path.join(outDir, 'beleg-ansicht.md'), belegAnsichtMarkdown(belegEvent));

  writeFileSync(
    path.join(outDir, 'verify.txt'),
    `$ auditwall verify ${SESSION_ID}\n${verify.out.replaceAll(home, '~/AuditWall')}\n`,
  );

  // 4. Pack gegenprüfen, wie beim Empfänger.
  const verifyPack = await runCli(['verify', '--pack', packPfad]);

  // 5. Zusammenfassung.
  const fingerprint =
    /Schlüssel-Fingerprint: (sha256:[0-9a-f:]+)/.exec(exportR.out)?.[1] ?? '(unbekannt)';
  log('AuditWall: Demo-Session erzeugt (offline, deterministische Belege).');
  log('');
  log(`Ausgabeordner: ${outDir}`);
  log('  - session.md               (lesbare Timeline)');
  log('  - beleg-ansicht.md         (Detailansicht eines Ereignisses)');
  log('  - management-report.html   (Bericht für Nicht-Techniker)');
  log('  - management-report.pdf');
  log('  - readiness.md / readiness.html (Audit-Readiness)');
  log('  - forensik-ecs.jsonl (+ Hash-Manifest, SIEM/ECS)');
  log('  - auditwall-audit-pack.zip (signiertes Audit-Pack)');
  log('  - events.jsonl / verify.txt');
  log('');
  log(`verify (Session):  ${verify.out.includes('GÜLTIG') ? 'GÜLTIG' : 'siehe verify.txt'}`);
  log(
    `verify --pack:     ${verifyPack.out.includes('GÜLTIG') ? 'GÜLTIG' : verifyPack.out.split('\n').pop()}`,
  );
  log(`Schlüssel-Fingerprint (Demo): ${fingerprint}`);
  log('');
  log(
    'Hinweis: Die lesbaren Belege sind bytegleich reproduzierbar; Event-IDs ' +
      '(ULID) und das Pack-ZIP enthalten einen Zufallsanteil.',
  );

  if (!args.keepHome) {
    rmSync(home, { recursive: true, force: true });
  } else {
    log('');
    log(`Temporäres AUDITWALL_HOME beibehalten: ${home}`);
  }
}

main().catch((fehler) => {
  process.stderr.write(
    `Demo fehlgeschlagen: ${fehler instanceof Error ? fehler.stack : String(fehler)}\n`,
  );
  process.exit(1);
});
