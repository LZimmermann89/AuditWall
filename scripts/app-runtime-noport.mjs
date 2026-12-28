#!/usr/bin/env node
/**
 * Laufzeit-Nachweis „kein Port": startet die GEBAUTE Electron-App
 * (`app-dist/main.mjs` via `electron .`), ermittelt den kompletten Prozessbaum
 * (Eltern + Renderer-/GPU-/Utility-Kinder), ruft nach stabilem Start
 * `lsof -nP -p <pids>` auf und prüft die Ausgabe mit `findeNetzwerkverstoesse`
 * aus src/main/lsof-scan.ts. Die App muss den Messzeitraum überleben (ein
 * Start-und-sofort-Crash ohne Sockets zählt NICHT als grün, sondern als
 * Fehlschlag).
 *
 * HEADLESS-UNSICHER — deshalb NICHT Teil von `npm run verify`, sondern eigenes
 * npm-Skript `app:test:runtime`. Fehlt ein Display oder ein
 * OS-Werkzeug (lsof/pgrep), wird der Lauf EXPLIZIT und sichtbar als
 * „übersprungen (Grund)" gemeldet und der manuelle Prüfweg protokolliert —
 * niemals still grün.
 *
 * Exit-Codes: 0 = sauber ODER übersprungen (mit sichtbarer Meldung);
 * 1 = Verstoß (offener/gebundener/ausgehender Port) oder unerwarteter Crash.
 *
 * Steuer-Env:
 *   AUDITWALL_SKIP_RUNTIME=1   → Lauf überspringen (z. B. CI ohne GUI)
 *   AUDITWALL_FORCE_RUNTIME=1  → Display-Heuristik übergehen und Start erzwingen
 *   AUDITWALL_RUNTIME_READY_MS → Wartezeit auf Kindprozesse (Default 25000)
 */

import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { build } from 'esbuild';

const hier = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(hier, '..');
const PRAEFIX = '[app-runtime-noport]';

function log(msg) {
  process.stdout.write(`${PRAEFIX} ${msg}\n`);
}

/** Sichtbar überspringen (kein Fehlschlag) und manuellen Prüfweg zeigen. */
function ueberspringen(grund) {
  log(`ÜBERSPRUNGEN (${grund}).`);
  log(
    'Manueller Prüfweg (mit Display): 1) `npm run app:build` 2) `npm run app:start`, ' +
      '3) in zweitem Terminal `lsof -nP -p $(pgrep -f Electron | paste -sd, -)`, es darf ' +
      'KEIN Socket im Zustand (LISTEN), KEIN auf festen Port gebundener (UDP-)Socket und ' +
      'KEINE ausgehende Nicht-Loopback-Verbindung erscheinen.',
  );
  process.exit(0);
}

function fehlschlag(grund) {
  log(`FEHLGESCHLAGEN: ${grund}`);
  process.exit(1);
}

/** Grobe Prüfung, ob überhaupt ein Display/GUI-Kontext vorliegt. */
function displayLage() {
  if (process.env.AUDITWALL_SKIP_RUNTIME === '1') {
    return { starten: false, grund: 'AUDITWALL_SKIP_RUNTIME=1 gesetzt' };
  }
  if (process.env.AUDITWALL_FORCE_RUNTIME === '1') {
    return { starten: true };
  }
  if (process.platform === 'linux' && !process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) {
    return { starten: false, grund: 'kein Display: weder $DISPLAY noch $WAYLAND_DISPLAY gesetzt' };
  }
  // macOS/Windows: kein zuverlässiger Env-Marker — Start wird versucht; ein
  // display-bedingter Fehlstart wird unten als Skip (nicht Fehlschlag) erkannt.
  return { starten: true };
}

/** Ist ein OS-Werkzeug im PATH vorhanden? */
function werkzeugDa(name) {
  // `name` ist ein vertrauenswürdiges Literal ('lsof'/'pgrep'); sh -c direkt
  // aufrufen (kein shell:true mit Args-Array → keine DEP0190-Warnung).
  return spawnSync('/bin/sh', ['-c', `command -v ${name} >/dev/null 2>&1`]).status === 0;
}

/** Lädt findeNetzwerkverstoesse/befundBericht aus dem TS-Modul (esbuild → data:). */
async function ladeScanner() {
  const r = await build({
    entryPoints: [path.join(repo, 'src', 'main', 'lsof-scan.ts')],
    bundle: true,
    format: 'esm',
    platform: 'node',
    write: false,
    logLevel: 'silent',
  });
  const text = r.outputFiles.map((f) => f.text).join('\n');
  return import(`data:text/javascript;charset=utf-8,${encodeURIComponent(text)}`);
}

/** Direkte Kind-PIDs eines Prozesses. */
function kindPids(pid) {
  const r = spawnSync('pgrep', ['-P', String(pid)], { encoding: 'utf8' });
  if (!r.stdout) {
    return [];
  }
  return r.stdout
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map((n) => Number(n));
}

/** Kompletter Prozessbaum (Wurzel + alle Nachfahren). */
function prozessbaum(wurzel) {
  const alle = new Set([wurzel]);
  const stapel = [wurzel];
  while (stapel.length > 0) {
    const p = stapel.pop();
    for (const k of kindPids(p)) {
      if (!alle.has(k)) {
        alle.add(k);
        stapel.push(k);
      }
    }
  }
  return [...alle];
}

function lebt(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** `lsof -nP -p pid1,pid2,…` — stdout (auch bei Teil-Exit-Code) zurückgeben. */
function lsofBaum(pids) {
  const r = spawnSync('lsof', ['-nP', '-p', pids.join(',')], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  });
  return r.stdout ?? '';
}

/** Prozessbaum sauber beenden (SIGTERM, dann SIGKILL als Nachfass). */
function baumBeenden(pids) {
  for (const sig of ['SIGTERM', 'SIGKILL']) {
    for (const pid of pids) {
      try {
        process.kill(pid, sig);
      } catch {
        /* schon beendet */
      }
    }
  }
}

async function main() {
  const mainMjs = path.join(repo, 'app-dist', 'main.mjs');
  if (!existsSync(mainMjs)) {
    fehlschlag(`gebaute App fehlt (${mainMjs}). Zuerst \`npm run app:build\` ausführen.`);
  }
  if (!werkzeugDa('lsof')) {
    ueberspringen('OS-Werkzeug `lsof` nicht im PATH: Prozessbaum nicht messbar');
  }
  if (!werkzeugDa('pgrep')) {
    ueberspringen('OS-Werkzeug `pgrep` nicht im PATH: Prozessbaum nicht ermittelbar');
  }
  const lage = displayLage();
  if (!lage.starten) {
    ueberspringen(lage.grund);
  }

  const { findeNetzwerkverstoesse, befundBericht } = await ladeScanner();
  const electronBin = (await import('electron')).default;
  const readyMs = Number(process.env.AUDITWALL_RUNTIME_READY_MS ?? 25000);

  log(`Starte gebaute App: ${electronBin} . (cwd ${repo})`);
  const kind = spawn(electronBin, ['.'], {
    cwd: repo,
    env: { ...process.env, ELECTRON_ENABLE_LOGGING: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stderr = '';
  let stdout = '';
  kind.stdout.on('data', (b) => (stdout += String(b)));
  kind.stderr.on('data', (b) => (stderr += String(b)));

  let beendet = false;
  let exitCode = null;
  let exitSignal = null;
  kind.on('exit', (code, signal) => {
    beendet = true;
    exitCode = code;
    exitSignal = signal;
  });

  // Auf stabilen GUI-Start warten: Chromium forkt Renderer-/GPU-/Utility-Kinder.
  // Erscheinen sie, ist die App real oben. Stirbt der Prozess vorher, ist das
  // ein Crash (Fehlschlag) — es sei denn, die Meldung deutet auf „kein Display".
  const bis = Date.now() + readyMs;
  let baum = [];
  while (Date.now() < bis) {
    if (beendet) {
      break;
    }
    baum = prozessbaum(kind.pid);
    if (baum.length > 1) {
      break; // Kindprozesse da → GUI oben
    }
    await delay(300);
  }

  const displayFehler =
    /cannot open display|Missing X server|no protocol specified|Gtk|GLXBadFBConfig|Failed to connect to the bus|X11|WAYLAND/i.test(
      stderr,
    );

  if (beendet || !lebt(kind.pid)) {
    // Prozess ist während/vor der Messung gestorben.
    const detail = `Exit-Code ${exitCode ?? 'null'}, Signal ${exitSignal ?? 'null'}`;
    if (displayFehler) {
      ueberspringen(
        `App konnte ohne Display nicht starten (${detail}). stderr-Auszug: ${stderr.trim().slice(0, 300)}`,
      );
    }
    fehlschlag(
      `App beendete sich vor der Messung (${detail}): Start-und-sofort-Crash zählt NICHT als sauber. stderr-Auszug: ${stderr.trim().slice(0, 500)}`,
    );
  }

  if (baum.length <= 1) {
    // Prozess lebt, aber keine GUI-Kinder → mit hoher Wahrscheinlichkeit ohne
    // Display offscreen hängend. Sichtbar überspringen statt falsch grün.
    baumBeenden(prozessbaum(kind.pid));
    ueberspringen(
      `binnen ${readyMs} ms keine Renderer-/GPU-Kindprozesse: vermutlich kein Display. ` +
        `stderr-Auszug: ${stderr.trim().slice(0, 300)}`,
    );
  }

  // Stabil oben: kurz nachsetzen lassen, dann Baum neu erfassen und messen.
  await delay(2000);
  baum = prozessbaum(kind.pid);
  log(`App oben: Prozessbaum: ${baum.join(', ')} (${baum.length} Prozesse).`);

  const ausgabe = lsofBaum(baum);
  const befund = findeNetzwerkverstoesse(ausgabe);
  const nochAmLeben = lebt(kind.pid);

  log(befundBericht(befund));

  // App wieder beenden.
  baumBeenden(baum);
  await delay(500);

  if (!nochAmLeben) {
    fehlschlag('App war zum Messzeitpunkt bereits tot: kein belastbarer Nachweis.');
  }
  if (!befund.sauber) {
    fehlschlag(
      `Netzwerk-Verstoß im laufenden Prozessbaum entdeckt (${befund.listen.length} LISTEN, ` +
        `${befund.gebunden.length} gebunden, ${befund.ausgehend.length} ausgehend).`,
    );
  }
  log(
    `OK: laufende App hält keinen Port offen und baut keine Nicht-Loopback-Verbindung auf ` +
      `(${befund.sockets.length} Inet-Socket(s) im Prozessbaum geprüft).`,
  );
  process.exit(0);
}

main().catch((fehler) => {
  fehlschlag(`unerwarteter Fehler: ${String(fehler?.stack ?? fehler)}`);
});
