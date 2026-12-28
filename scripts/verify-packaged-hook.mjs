#!/usr/bin/env node
/**
 * AuditWall: Aufzeichnung mit dem Hook aus der verpackten App prüfen
 * ==================================================================
 *
 * Belegt, dass der EIGENSTÄNDIGE Aufzeichnungs-Hook im ausgelieferten
 * macOS-Bundle wirklich aufzeichnet — nicht der Repo-Hook, sondern die
 * per esbuild gebündelte, selbst-enthaltene Datei:
 *
 *   dist/AuditWall.app/Contents/Resources/app/hooks/auditwall-hook.mjs
 *
 * Der Hook liest — wie unter echtem Claude Code — EIN Hook-Event als JSON über
 * stdin und schreibt append-only in die Audit-Wurzel. Diese Prüfung ruft ihn
 * mit `spawnSync` auf (env: AUDITWALL_HOME auf einen Wegwerf-Ordner, input: das
 * Event über stdin) und prüft danach die reale Wirkung auf der Platte.
 *
 * Geprüft wird (alles gegen die VERPACKTE App, offline, ohne Netz/Port):
 *   1. Aufzeichnung   — ein realistisches PreToolUse(Bash)-Event landet als
 *                       Audit-Ereignis in der Sandbox-Audit-Wurzel.
 *   2. Append-only    — ein zweites Event hängt NUR an (die zuvor
 *                       geschriebenen Bytes bleiben unverändert; die Datei
 *                       wächst strikt).
 *   3. verify GÜLTIG  — `packages/cli/dist/bin.js verify <session>` rechnet die
 *                       Hash-Kette nach und meldet „GÜLTIG".
 *   4. Fail-open      — kaputte stdin-Eingabe → Exit 0 OHNE Blockade und die
 *                       Session bleibt BYTEGLEICH (unberührt); verify bleibt
 *                       „GÜLTIG".
 *
 * Fehlt das Bundle, wird auf macOS einmalig `npm run app:package` versucht.
 *
 * Isolation: AUDITWALL_HOME und HOME zeigen auf einen frischen
 * mkdtemp-Ordner. Weder ~/.claude noch die echte Audit-Wurzel (~/AuditWall)
 * werden berührt. Kein Netzwerk, kein Port, keine Telemetrie.
 *
 * DETERMINISMUS: Die von diesem Skript AUTORISIERTEN Event-Payloads sind
 * statisch (kein Date.now/Random). Die Zeitstempel/ULIDs/Hashes stammen aus dem
 * Recorder selbst — sie variieren pro Lauf.
 *
 * Aufruf:
 *   node scripts/verify-packaged-hook.mjs [--keep-home]
 *     --keep-home   Den Sandbox-Ordner nicht löschen (zum Nachsehen).
 *
 * Exit-Code: 0 = alle Belege erbracht; 1 = mindestens ein Beleg fehlt.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const HIER = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HIER, '..');
const APP = path.join(REPO, 'dist/AuditWall.app');
const HOOK = path.join(APP, 'Contents/Resources/app/hooks/auditwall-hook.mjs');
const CLI = path.join(REPO, 'packages/cli/dist/bin.js');
const SESSION_ID = 'packaged-hook';

const KEEP_HOME = process.argv.slice(2).includes('--keep-home');

// --- kleine Prüf-Helfer -------------------------------------------------------
let bestanden = 0;
function ok(bedingung, meldung) {
  if (bedingung) {
    bestanden += 1;
    process.stdout.write(`  OK   ${meldung}\n`);
  } else {
    throw new Error(`FEHLGESCHLAGEN: ${meldung}`);
  }
}

/** Rekursiv alle Dateien unter einem Ordner sammeln (für Snapshots/Suche). */
function alleDateien(dir, acc = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) alleDateien(p, acc);
    else acc.push(p);
  }
  return acc;
}

/**
 * Ruft den verpackten Hook wie Claude Code auf: das Event kommt über stdin,
 * die Audit-Wurzel wird per AUDITWALL_HOME auf die Sandbox gelenkt. Env wird
 * IM Prozessaufruf gesetzt (spawnSync {env}), nicht als Shell-Prefix.
 */
function ruftHook(home, eingabe) {
  return spawnSync(process.execPath, [HOOK], {
    input: eingabe,
    env: { ...process.env, AUDITWALL_HOME: home, HOME: home },
    encoding: 'utf8',
  });
}

/** Findet die (einzige) events.jsonl-Datei in der Sandbox-Audit-Wurzel. */
function findeEventsDatei(home) {
  const treffer = alleDateien(home).filter((f) => path.basename(f) === 'events.jsonl');
  if (treffer.length !== 1) {
    throw new Error(`Erwartete genau eine events.jsonl, gefunden: ${treffer.length}`);
  }
  return treffer[0];
}

function main() {
  // 0) Bundle vorhanden? Sonst auf macOS einmalig paketieren.
  if (!existsSync(HOOK)) {
    if (process.platform !== 'darwin') {
      throw new Error(
        `Bundle fehlt und Paketierung ist nur auf macOS möglich (Plattform: ${process.platform}). ` +
          `Erwartet: ${HOOK}`,
      );
    }
    process.stdout.write('Bundle fehlt, führe »npm run app:package« aus …\n');
    const pack = spawnSync('npm', ['run', 'app:package'], {
      cwd: REPO,
      stdio: 'inherit',
      env: process.env,
    });
    if (pack.status !== 0 || !existsSync(HOOK)) {
      throw new Error('»npm run app:package« hat den Bundle-Hook nicht erzeugt.');
    }
  }
  process.stdout.write(`Verpackter Hook: ${HOOK}\n`);

  // Sandbox-Audit-Wurzel (Wegwerf). Ein Unter-„Projekt" macht den Workspace realistisch.
  const home = mkdtempSync(path.join(os.tmpdir(), 'auditwall-packaged-home-'));
  const projekt = path.join(home, 'projekt-shop');
  mkdirSync(projekt, { recursive: true });
  process.stdout.write(`Sandbox AUDITWALL_HOME/HOME: ${home}\n\n`);

  try {
    // === 1) AUFZEICHNUNG: realistisches PreToolUse(Bash)-Event über stdin ===
    const event1 = JSON.stringify({
      hook_event_name: 'PreToolUse',
      session_id: SESSION_ID,
      cwd: projekt,
      tool_name: 'Bash',
      tool_input: { command: 'npm run build', description: 'Projekt bauen' },
    });
    const r1 = ruftHook(home, event1);
    process.stdout.write('[1] Aufzeichnung (PreToolUse Bash »npm run build«)\n');
    ok(r1.status === 0, `Hook Exit 0 (tatsächlich: ${r1.status})`);
    ok(r1.stdout === '', 'Kein stdout (zulässiges Kommando, keine Blockade)');

    const eventsDatei = findeEventsDatei(home);
    const snap1 = readFileSync(eventsDatei, 'utf8');
    const zeilen1 = snap1.trim().split('\n').filter(Boolean);
    ok(zeilen1.length >= 1, `Mindestens 1 Ereignis geschrieben (${zeilen1.length})`);
    const ev1 = JSON.parse(zeilen1[0]);
    ok(ev1.event_type === 'tool.pre', `Erstes Ereignis ist tool.pre (${ev1.event_type})`);
    ok(
      ev1?.tool?.input_redacted?.command === 'npm run build',
      'Aufgezeichnetes Kommando stimmt mit der stdin-Eingabe überein',
    );
    ok(
      ev1?.session?.session_id === SESSION_ID,
      `Ereignis trägt die erwartete session_id (${ev1?.session?.session_id})`,
    );

    // === 2) APPEND-ONLY: zweites Event hängt nur an, vorheriges bleibt gleich ===
    const event2 = JSON.stringify({
      hook_event_name: 'PostToolUse',
      session_id: SESSION_ID,
      cwd: projekt,
      tool_name: 'Bash',
      tool_input: { command: 'npm run build', description: 'Projekt bauen' },
      tool_response: { exit_code: 0, stdout: 'Build erfolgreich.' },
    });
    const r2 = ruftHook(home, event2);
    process.stdout.write('\n[2] Append-only (zweites Event PostToolUse Bash)\n');
    ok(r2.status === 0, `Hook Exit 0 (tatsächlich: ${r2.status})`);

    const snap2 = readFileSync(eventsDatei, 'utf8');
    const zeilen2 = snap2.trim().split('\n').filter(Boolean);
    ok(snap2.startsWith(snap1), 'Bereits geschriebene Bytes sind unverändert (nur angehängt)');
    ok(
      snap2.length > snap1.length,
      `Datei ist strikt gewachsen (${snap1.length} → ${snap2.length} Bytes)`,
    );
    ok(
      zeilen2.length > zeilen1.length,
      `Ereigniszahl gewachsen (${zeilen1.length} → ${zeilen2.length})`,
    );

    // === 3) VERIFY: Hash-Kette der Session nachrechnen ===
    process.stdout.write('\n[3] verify (Hash-Kette der Session nachrechnen)\n');
    const v = spawnSync(process.execPath, [CLI, 'verify', SESSION_ID], {
      env: { ...process.env, AUDITWALL_HOME: home, HOME: home },
      encoding: 'utf8',
    });
    ok(v.status === 0, `verify Exit 0 (tatsächlich: ${v.status})`);
    ok(v.stdout.includes('Hash-Kette: gültig'), 'verify meldet »Hash-Kette: gültig«');
    // »Ergebnis: GÜLTIG« statt nur »GÜLTIG« — Letzteres ist Teilstring von »UNGÜLTIG«.
    ok(v.stdout.includes('Ergebnis: GÜLTIG'), 'verify meldet Gesamtergebnis »GÜLTIG«');

    // === 4) FAIL-OPEN: kaputte Eingabe → Exit 0, Session bytegleich (unberührt) ===
    process.stdout.write('\n[4] Fail-open (kaputte stdin-Eingabe)\n');
    const rBad = ruftHook(home, 'das ist kein gültiges JSON {{{{ ][');
    ok(rBad.status === 0, `Hook Exit 0 trotz Müll-Eingabe (tatsächlich: ${rBad.status})`);
    ok(rBad.stdout === '', 'Keine Blockade auf stdout, die Claude-Session bliebe unberührt');

    const snap3 = readFileSync(eventsDatei, 'utf8');
    ok(snap3 === snap2, 'events.jsonl ist BYTEGLEICH, die Session wurde nicht angefasst');

    const v2 = spawnSync(process.execPath, [CLI, 'verify', SESSION_ID], {
      env: { ...process.env, AUDITWALL_HOME: home, HOME: home },
      encoding: 'utf8',
    });
    ok(
      v2.status === 0 && v2.stdout.includes('Ergebnis: GÜLTIG'),
      'verify bleibt nach der Müll-Eingabe »GÜLTIG«',
    );

    // --- Zusammenfassung + echte Belegausgabe ---
    process.stdout.write('\n');
    process.stdout.write(
      `ERGEBNIS: ${bestanden} Prüfungen bestanden. Die verpackte App zeichnet auf.\n\n`,
    );
    process.stdout.write('--- reale verify-Ausgabe (Beleg) ---\n');
    process.stdout.write(v.stdout.trim() + '\n');
    process.stdout.write('--- aufgezeichnete Ereignistypen ---\n');
    process.stdout.write(zeilen2.map((z) => `  ${JSON.parse(z).event_type}`).join('\n') + '\n');
  } finally {
    if (KEEP_HOME) {
      process.stdout.write(`\nSandbox beibehalten: ${home}\n`);
    } else {
      rmSync(home, { recursive: true, force: true });
    }
  }
}

try {
  main();
  process.exitCode = 0;
} catch (fehler) {
  process.stderr.write(`\n${fehler instanceof Error ? fehler.message : String(fehler)}\n`);
  process.exitCode = 1;
}
