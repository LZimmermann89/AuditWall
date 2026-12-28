#!/usr/bin/env node
/**
 * AuditWall: Reproduzierbare Tamper-Demo (offline, ohne Fremdpakete)
 * ===================================================================
 *
 * Diese Demo zeigt die wichtigste Eigenschaft der Akte: Nachträgliche Änderungen
 * an einer aufgezeichneten Session erkennt `auditwall verify`. Verhindern kann
 * eine lokale Datei sie nicht.
 *
 * Ablauf:
 *   1. Eine realistische Session wird über den ECHTEN Hook-Runner
 *      (`auditwall hook`, dieselbe Pipeline wie im Produktivbetrieb) in einem
 *      WEGWERF-AUDITWALL_HOME (mkdtemp) gegen ein WEGWERF-Git-Repo aufgezeichnet.
 *      Dabei entsteht u. a. ein echter, im Manifest verankerter Evidenz-Diff.
 *   2. `verify` auf die UNVERÄNDERTE Session  → Ergebnis GÜLTIG (Exit 0).
 *   3. DREI unabhängige Manipulationen, jede auf einer FRISCHEN Kopie:
 *        A) ein Event-Feld ändern      (events.jsonl)         → Hash-Kette bricht
 *        B) eine Event-Zeile entfernen (events.jsonl)         → Kette/Länge bricht
 *        C) einen Evidenz-Diff austauschen (evidence/diffs/…) → Manifest-Hash bricht
 *      Jede Manipulation wird mit `verify` geprüft → Ergebnis UNGÜLTIG (Exit 1).
 *
 * Ausgabe: klare ✓/✗-Matrix. Exit-Code 0 NUR, wenn ALLE Erwartungen erfüllt
 * sind (unverändert = gültig, alle drei Manipulationen = ungültig). Weicht auch
 * nur ein Fall ab, endet die Demo mit Exit 1.
 *
 * Vollständig LOKAL/OFFLINE: kein Netzwerk, kein Port, keine Telemetrie. Es
 * werden nur ein temporäres AUDITWALL_HOME und ein temporäres Git-Repo unter
 * dem System-Temp-Ordner angelegt und am Ende wieder gelöscht (außer bei
 * --keep-home). Weder ~/.claude noch das echte Audit-Verzeichnis (~/AuditWall)
 * werden berührt.
 *
 * Grenze (siehe docs/REPRODUZIERBARKEIT.md): Event-IDs sind ULIDs mit einem
 * Zufallsanteil, und der Git-Commit-Hash des Wegwerf-Repos variiert pro Lauf. Die Demo prüft
 * deshalb das VERHALTEN (gültig vs. ungültig, Exit-Codes) — dieses ist
 * reproduzierbar — nicht die exakten Bytes der Kennungen. Die Zeitstempel sind
 * über eine fest verdrahtete Uhr stabil.
 *
 * Aufruf:
 *   node scripts/demo-tamper.mjs [--keep-home] [--quiet]
 *
 *   --keep-home   Die Wegwerf-Ordner (HOME + Git-Repo) nicht löschen (zum Stöbern).
 *   --quiet       Nur die Ergebnis-Matrix und das Fazit ausgeben.
 *
 * Voraussetzung: `npm run build` wurde ausgeführt (die dist/-Ordner existieren).
 */

import { execFileSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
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

// --- Deterministische Uhr -----------------------------------------------------
// Fixiert globalThis.Date auf eine pro Ereignis gesetzte Zeit ⇒ stabile
// observed_at-Zeitstempel in der aufgezeichneten Session (kein Date.now-Rauschen).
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
  const args = { keepHome: false, quiet: false };
  for (const a of argv) {
    if (a === '--keep-home') {
      args.keepHome = true;
    } else if (a === '--quiet') {
      args.quiet = true;
    } else if (a === '--help' || a === '-h') {
      process.stdout.write('Aufruf: node scripts/demo-tamper.mjs [--keep-home] [--quiet]\n');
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

// --- JSONL-Helfer -------------------------------------------------------------
function jsonlZeilen(pfad) {
  return readFileSync(pfad, 'utf8')
    .split('\n')
    .filter((z) => z.trim() !== '');
}

function schreibeJsonlZeilen(pfad, zeilen) {
  writeFileSync(pfad, `${zeilen.join('\n')}\n`);
}

/** Findet rekursiv den ersten Evidenz-Diff (evidence/diffs/*.diff). */
function findeEvidenzDiff(sessionDir) {
  const dir = path.join(sessionDir, 'evidence', 'diffs');
  if (!existsSync(dir)) return null;
  const treffer = readdirSync(dir).filter((n) => n.endsWith('.diff'));
  return treffer.length > 0 ? path.join(dir, treffer[0]) : null;
}

// --- Die drei Manipulationen (jede arbeitet auf einer FRISCHEN Kopie) ----------
// Jede Funktion verändert genau EINE Sache und liefert eine kurze deutsche
// Beschreibung dessen, was manipuliert wurde.

/** A) Ein einzelnes Event-Feld in events.jsonl umschreiben. */
function manipuliereEventFeld(sessionDir) {
  const pfad = path.join(sessionDir, 'events.jsonl');
  const zeilen = jsonlZeilen(pfad);
  // Das Bash-tool.post-Event suchen und das protokollierte Kommando fälschen —
  // als hätte jemand nachträglich verschleiert, was die KI wirklich ausführte.
  const idx = zeilen.findIndex((z) => {
    const e = JSON.parse(z);
    return e.event_type === 'tool.post' && e.tool?.name === 'Bash';
  });
  if (idx === -1) throw new Error('Kein Bash-tool.post-Event gefunden.');
  const event = JSON.parse(zeilen[idx]);
  const vorher = event.tool.input_redacted.command;
  event.tool.input_redacted.command = 'npm run deploy:prod';
  // integrity-Block bleibt unangetastet — genau das verrät die Fälschung, weil
  // verify den event_hash aus dem (nun geänderten) Inhalt neu berechnet.
  zeilen[idx] = JSON.stringify(event);
  schreibeJsonlZeilen(pfad, zeilen);
  return `Kommando im Bash-Event von »${vorher}« auf »npm run deploy:prod« geändert`;
}

/** B) Eine ganze Event-Zeile aus events.jsonl entfernen (Kette bleibt unberührt). */
function entferneEventZeile(sessionDir) {
  const pfad = path.join(sessionDir, 'events.jsonl');
  const zeilen = jsonlZeilen(pfad);
  // Den User-Prompt löschen — als wollte jemand die belastende Anweisung tilgen.
  const idx = zeilen.findIndex((z) => JSON.parse(z).event_type === 'prompt.user');
  if (idx === -1) throw new Error('Kein prompt.user-Event gefunden.');
  zeilen.splice(idx, 1);
  schreibeJsonlZeilen(pfad, zeilen);
  return 'prompt.user-Zeile aus events.jsonl entfernt (hash-chain.jsonl unverändert)';
}

/** C) Einen im Manifest verankerten Evidenz-Diff durch anderen Inhalt ersetzen. */
function tauscheEvidenzDiff(sessionDir) {
  const diffPfad = findeEvidenzDiff(sessionDir);
  if (diffPfad === null) throw new Error('Kein Evidenz-Diff (evidence/diffs/*.diff) gefunden.');
  // Einen harmlos aussehenden, aber gefälschten Diff unterschieben.
  writeFileSync(
    diffPfad,
    'diff --git a/app.txt b/app.txt\n' +
      '--- a/app.txt\n' +
      '+++ b/app.txt\n' +
      '@@ -1 +1 @@\n' +
      '-urspruenglich\n' +
      '+voellig-harmlose-aenderung\n',
  );
  return `Evidenz-Diff ${path.basename(diffPfad)} durch gefälschten Inhalt ersetzt`;
}

async function main() {
  const args = parseArgumente(process.argv.slice(2));
  const log = (msg = '') => {
    if (!args.quiet) process.stdout.write(`${msg}\n`);
  };
  const immer = (msg = '') => process.stdout.write(`${msg}\n`);
  const { cli, store } = await ladeLibs();

  // --- Wegwerf-Umgebung: getrenntes AUDITWALL_HOME und Git-Repo ---------------
  // Getrennt gehalten, damit der Audit-Store nicht in den Arbeitsbaum des
  // Git-Repos schreibt (sonst verunreinigte git-status-Ausgabe).
  const home = mkdtempSync(path.join(os.tmpdir(), 'auditwall-tamper-home-'));
  const repo = mkdtempSync(path.join(os.tmpdir(), 'auditwall-tamper-repo-'));
  const arbeitsordner = [home, repo];

  const git = (gitArgs) => execFileSync('git', gitArgs, { cwd: repo, stdio: 'ignore' });
  git(['init', '-q']);
  git(['config', 'user.email', 'demo@example.invalid']);
  git(['config', 'user.name', 'Demo']);
  git(['config', 'commit.gpgsign', 'false']);
  writeFileSync(path.join(repo, 'app.txt'), 'urspruenglich\n');
  git(['add', 'app.txt']);
  git(['commit', '-qm', 'init']);

  const SID = 'tamperdemo1';
  const runCli = async (argv, stdin = '') => {
    const out = [];
    const err = [];
    const code = await cli.runCli(argv, {
      // HOME zusätzlich auf das Wegwerf-Verzeichnis: hermetisch, damit weder
      // ~/.claude noch ein home-basierter Default berührt wird (AUDITWALL_HOME
      // steuert die Audit-Wurzel bereits, HOME schützt jeden weiteren Pfad).
      env: { ...process.env, HOME: home, AUDITWALL_HOME: home },
      cwd: repo,
      out: (l) => out.push(l),
      err: (l) => err.push(l),
      readStdin: async () => stdin,
    });
    return { code, out: out.join('\n'), err: err.join('\n') };
  };
  const payload = (obj) => JSON.stringify({ cwd: repo, session_id: SID, ...obj });
  const hook = async (obj) => {
    const r = await runCli(['hook'], payload(obj));
    if (r.code !== 0) {
      process.stderr.write(`Hook fehlgeschlagen (${JSON.stringify(obj)}): ${r.err}\n`);
      cleanup();
      process.exit(1);
    }
  };

  // --- 1. Saubere Session aufzeichnen (echte Hook-Pipeline) ------------------
  log('AuditWall: Reproduzierbare Tamper-Demo');
  log('========================================');
  log('');
  log(`Sandbox-HOME:      ${home}`);
  log(`Wegwerf-Git-Repo:  ${repo}`);
  log('');
  log('[1] Zeichne eine saubere Session über »auditwall hook« auf …');

  setzeZeit('2026-05-04T09:00:00.000Z');
  await hook({ hook_event_name: 'SessionStart', model: 'claude-opus-4' });
  setzeZeit('2026-05-04T09:00:05.000Z');
  await hook({
    hook_event_name: 'UserPromptSubmit',
    prompt: 'Bitte app.txt anpassen und danach die Tests laufen lassen.',
  });
  setzeZeit('2026-05-04T09:00:10.000Z');
  await hook({
    hook_event_name: 'PreToolUse',
    tool_name: 'Edit',
    tool_input: { file_path: 'app.txt' },
  });
  // Der »Edit« findet real statt ⇒ liefert einen echten Arbeitsbaum-Diff.
  writeFileSync(path.join(repo, 'app.txt'), 'geaendert durch KI\n');
  setzeZeit('2026-05-04T09:00:12.000Z');
  await hook({
    hook_event_name: 'PostToolUse',
    tool_name: 'Edit',
    tool_input: { file_path: 'app.txt' },
    tool_response: { success: true },
  });
  setzeZeit('2026-05-04T09:00:20.000Z');
  await hook({
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command: 'npm test' },
  });
  setzeZeit('2026-05-04T09:00:24.000Z');
  await hook({
    hook_event_name: 'PostToolUse',
    tool_name: 'Bash',
    tool_input: { command: 'npm test' },
    tool_response: { exit_code: 0, stdout: 'Tests 12 passed (12)' },
  });
  setzeZeit('2026-05-04T09:00:28.000Z');
  await hook({ hook_event_name: 'Stop', last_assistant_message: 'Fertig, alle Tests sind gruen.' });
  setzeZeit('2026-05-04T09:00:30.000Z');
  await hook({ hook_event_name: 'SessionEnd' });

  const sessions = store.listSessions(home);
  if (sessions.length !== 1) {
    process.stderr.write(`Fehler: erwartete genau 1 Session, fand ${sessions.length}.\n`);
    cleanup();
    process.exit(1);
  }
  const originalDir = sessions[0].sessionDir;
  const eventAnzahl = jsonlZeilen(path.join(originalDir, 'events.jsonl')).length;
  const diffPfad = findeEvidenzDiff(originalDir);
  log(
    `    Aufgezeichnet: ${eventAnzahl} Events, Evidenz-Diff ` +
      `${diffPfad ? path.basename(diffPfad) : '(keiner)'} im Manifest verankert.`,
  );
  if (diffPfad === null) {
    process.stderr.write('Fehler: kein Evidenz-Diff erzeugt, Git-Evidenz fehlt.\n');
    cleanup();
    process.exit(1);
  }
  log('');

  // --- 2./3. Prüf-Fälle: unverändert + drei Manipulationen -------------------
  // Jede Manipulation läuft auf einer frischen Kopie des Originals, damit die
  // Fälle unabhängig sind (eine Manipulation beeinflusst die andere nicht).
  const kopiereFrisch = (name) => {
    const ziel = path.join(home, 'kopien', name);
    mkdirSync(path.dirname(ziel), { recursive: true });
    cpSync(originalDir, ziel, { recursive: true });
    return ziel;
  };

  /** Extrahiert eine kurze Begründung aus der verify-Ausgabe (für die Anzeige). */
  const kurzGrund = (out) => {
    const zeilen = out.split('\n').map((z) => z.trim());
    const grund = zeilen.find((z) => z.startsWith('Grund:'));
    if (grund) return grund.replace(/^Grund:\s*/, '').replace(/\.$/, '');
    const manifest = zeilen.find((z) => z.startsWith('- ') && z.includes('sha256'));
    if (manifest) return `Manifest-Datei-Hash weicht ab (${manifest.replace(/^- /, '')})`;
    const mh = zeilen.find((z) => z.includes('Manifest-Datei-Hashes: UNGÜLTIG'));
    if (mh) return 'Manifest-Datei-Hash weicht ab';
    return '(siehe verify-Ausgabe)';
  };

  const faelle = [
    {
      nr: '0',
      titel: 'UNVERÄNDERT',
      erwartet: 'gültig',
      erwarteterExit: 0,
      praeparieren: () => ({ dir: kopiereFrisch('00-unveraendert'), notiz: 'nichts verändert' }),
    },
    {
      nr: '1',
      titel: 'Event-Feld geändert',
      erwartet: 'ungültig',
      erwarteterExit: 1,
      praeparieren: () => {
        const dir = kopiereFrisch('01-event-feld');
        return { dir, notiz: manipuliereEventFeld(dir) };
      },
    },
    {
      nr: '2',
      titel: 'Event-Zeile entfernt',
      erwartet: 'ungültig',
      erwarteterExit: 1,
      praeparieren: () => {
        const dir = kopiereFrisch('02-event-zeile');
        return { dir, notiz: entferneEventZeile(dir) };
      },
    },
    {
      nr: '3',
      titel: 'Evidenz-Diff getauscht',
      erwartet: 'ungültig',
      erwarteterExit: 1,
      praeparieren: () => {
        const dir = kopiereFrisch('03-evidenz-diff');
        return { dir, notiz: tauscheEvidenzDiff(dir) };
      },
    },
  ];

  log('[2] Führe die Prüf-Fälle aus (jeder auf einer frischen Kopie) …');
  log('');
  const ergebnisse = [];
  for (const fall of faelle) {
    const { dir, notiz } = fall.praeparieren();
    const v = await runCli(['verify', dir]);
    const tatsaechlichGueltig = v.code === 0;
    const erfuellt = v.code === fall.erwarteterExit;
    const verifyLabel = tatsaechlichGueltig ? 'GÜLTIG' : 'UNGÜLTIG';
    ergebnisse.push({
      fall,
      notiz,
      exit: v.code,
      verifyLabel,
      erfuellt,
      grund: tatsaechlichGueltig ? '' : kurzGrund(v.out),
    });
    log(`    Fall ${fall.nr} (${fall.titel}): ${notiz}`);
    log(`      → verify Exit ${v.code} = ${verifyLabel}${erfuellt ? '' : '  ‹UNERWARTET›'}`);
    log('');
  }

  // --- Ergebnis-Matrix (immer, auch bei --quiet) -----------------------------
  immer('Ergebnis-Matrix:');
  immer('  Fall  Manipulation             erwartet   verify     ok');
  immer('  ----  -----------------------  ---------  ---------  ---');
  for (const r of ergebnisse) {
    const zeile =
      `  ${r.fall.nr.padEnd(4)}  ${r.fall.titel.padEnd(23)}  ` +
      `${r.fall.erwartet.padEnd(9)}  ${r.verifyLabel.padEnd(9)}  ${r.erfuellt ? '✓' : '✗'}`;
    immer(zeile);
  }
  immer('');
  for (const r of ergebnisse) {
    if (r.grund) immer(`  Fall ${r.fall.nr} erkannt: ${r.grund}`);
  }

  const alleErfuellt = ergebnisse.every((r) => r.erfuellt);
  immer('');
  if (alleErfuellt) {
    immer(
      `Fazit: ${ergebnisse.length}/${ergebnisse.length} Erwartungen erfüllt, die unveränderte ` +
        'Session ist GÜLTIG, alle drei Manipulationen sind UNGÜLTIG. Nachträgliche ' +
        'Änderungen fallen bei der Prüfung auf. ✓',
    );
  } else {
    const gescheitert = ergebnisse
      .filter((r) => !r.erfuellt)
      .map((r) => r.fall.nr)
      .join(', ');
    immer(`Fazit: FEHLGESCHLAGEN. Unerwartetes verify-Ergebnis in Fall/Fällen: ${gescheitert}. ✗`);
  }

  function cleanup() {
    if (args.keepHome) return;
    for (const ordner of arbeitsordner) {
      rmSync(ordner, { recursive: true, force: true });
    }
  }

  if (args.keepHome) {
    immer('');
    immer(`Wegwerf-Ordner beibehalten (--keep-home): ${home}  |  ${repo}`);
  } else {
    cleanup();
  }

  process.exit(alleErfuellt ? 0 : 1);
}

main().catch((fehler) => {
  process.stderr.write(
    `Demo fehlgeschlagen: ${fehler instanceof Error ? fehler.stack : String(fehler)}\n`,
  );
  process.exit(1);
});
