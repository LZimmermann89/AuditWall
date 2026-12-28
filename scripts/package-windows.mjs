#!/usr/bin/env node
/**
 * Verpackt die Electron-Desktop-App zu einem eigenstaendigen, startbaren
 * **AuditWall.exe** (Windows) — mit echtem Namen und Fenster-/Taskbar-Icon.
 *
 * OHNE NEUE DEPENDENCIES / OHNE NETZ (analog zu package-macos.mjs):
 *  - Es wird die bereits vorhandene Windows-Electron-Runtime
 *    `node_modules/electron/dist/electron.exe` als Vorlage kopiert (kein Download).
 *    `npm ci` legt sie nicht an; das macht einmalig `npx install-electron --no`.
 *  - Nur `esbuild` (bereits devDep) buendelt den eigenstaendigen Aufzeichnungs-Hook.
 *
 * BRAUCHT DIE WIN32-ELECTRON-RUNTIME: Das npm-Paket `electron` liefert je
 * Plattform NUR die Binary der aktuellen Plattform. Die win32-Runtime
 * (electron.exe) entsteht daher normalerweise erst, wenn `npx install-electron --no`
 * AUF WINDOWS laeuft (oder gezielt per `npm_config_platform=win32` als Cross-Build).
 * Genau darauf prueft das Skript unten (nicht auf `process.platform`): Fehlt
 * electron.exe (z. B. auf macOS, wo dist eine Electron.app ist), bricht es mit
 * klarer Meldung ab statt ein kaputtes Artefakt zu erzeugen.
 *
 * Grenzen:
 *  - Das EXPLORER-Datei-Icon der .exe wird NICHT umgesetzt (das braucht `rcedit`
 *    bzw. electron-builder). Fenster- und Taskbar-Icon zeigen das AuditWall-Icon
 *    zur Laufzeit (BrowserWindow.icon in main.ts, siehe fensterIconPfad()).
 *  - Es wird NICHT code-signiert (Windows-Signatur braucht ein Zertifikat).
 *    SmartScreen zeigt daher bei frisch geladenen Builds „Unbekannter Herausgeber".
 *
 * Aufruf (auf Windows): `npm run app:package:win` → Ergebnis: `dist\\AuditWall\\AuditWall.exe`.
 */

import { spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  renameSync,
  rmSync,
  writeFileSync,
  readFileSync,
} from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { buendleHook } from './hook-buendel.mjs';
import { lizenzBeilegen } from './lizenz-beilegen.mjs';

const APP_NAME = 'AuditWall';

const hier = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(hier, '..');
const electronDist = path.join(repo, 'node_modules', 'electron', 'dist');
const electronExe = path.join(electronDist, 'electron.exe');
const appDist = path.join(repo, 'app-dist');
const ico = path.join(repo, 'resources', `${APP_NAME}.ico`);
const distDir = path.join(repo, 'dist');
const outDir = path.join(distDir, APP_NAME);
const outExe = path.join(outDir, `${APP_NAME}.exe`);

function version() {
  try {
    return JSON.parse(readFileSync(path.join(repo, 'package.json'), 'utf8')).version ?? '1.0.0';
  } catch {
    return '1.0.0';
  }
}

function log(msg) {
  process.stdout.write(`[package:win] ${msg}\n`);
}

function lauf(bin, args, opts = {}) {
  // Auf Windows sind npm/npx .cmd-Skripte → ohne sh:true findet spawn sie nicht.
  const res = spawnSync(bin, args, {
    stdio: 'inherit',
    shell: process.platform === 'win32',
    ...opts,
  });
  if (res.status !== 0) {
    throw new Error(`${bin} ${args.join(' ')} → Exit ${res.status ?? 'null'}`);
  }
  return res;
}

async function paketieren() {
  // 0. Vorbedingungen ------------------------------------------------------
  if (!existsSync(electronExe)) {
    throw new Error(
      `Windows-Electron-Runtime fehlt: ${electronExe}\n` +
        'Dieses Skript erzeugt AuditWall.exe und muss AUF WINDOWS laufen, wo ' +
        '`npx install-electron --no` die win32-Electron-Binary (electron.exe) laedt. Auf ' +
        'macOS/Linux liefert das electron-Paket nur die dortige Runtime.',
    );
  }
  if (!existsSync(ico)) {
    throw new Error(`Icon fehlt: ${ico}`);
  }

  // 1. Frisches app-dist sicherstellen (buendelt AuditWall.ico mit ein) ----
  log('baue app-dist frisch (npm run app:build) …');
  lauf('npm', ['run', 'app:build'], { cwd: repo });
  if (!existsSync(path.join(appDist, 'main.mjs'))) {
    throw new Error('app-dist/main.mjs fehlt nach app:build.');
  }

  // 2. Electron-Runtime → dist\AuditWall\ ---------------------------------
  log('kopiere Electron-Runtime → dist\\AuditWall …');
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(distDir, { recursive: true });
  cpSync(electronDist, outDir, { recursive: true });

  // 3. electron.exe → AuditWall.exe ---------------------------------------
  renameSync(path.join(outDir, 'electron.exe'), outExe);
  log(`ausfuehrbare Datei umbenannt → ${APP_NAME}.exe`);

  // 4. App-Ressourcen: resources\app\ -------------------------------------
  //    Electron laedt `resources/app/` (vor default_app.asar). main.mjs ist
  //    self-contained; nur app-dist (inkl. AuditWall.ico) + Hook werden gebraucht.
  const resDir = path.join(outDir, 'resources');
  const appRoot = path.join(resDir, 'app');
  rmSync(appRoot, { recursive: true, force: true });
  mkdirSync(appRoot, { recursive: true });
  cpSync(appDist, path.join(appRoot, 'app-dist'), { recursive: true });
  lizenzBeilegen(appRoot);
  const v = version();
  writeFileSync(
    path.join(appRoot, 'package.json'),
    `${JSON.stringify(
      { name: 'auditwall', productName: APP_NAME, version: v, main: 'app-dist/main.mjs' },
      null,
      2,
    )}\n`,
    'utf8',
  );
  log(`resources\\app angelegt (Name=${APP_NAME}, Version=${v}).`);

  // 5. Eigenstaendigen Aufzeichnungs-Hook buendeln (self-contained) -------
  //    main.mjs sucht ihn unter <app-dist>\..\hooks\auditwall-hook.mjs.
  log('buendle eigenstaendigen Aufzeichnungs-Hook (esbuild) …');
  const hookOut = await buendleHook(path.join(appRoot, 'hooks'));
  if (!existsSync(hookOut)) {
    throw new Error('Hook-Buendelung fehlgeschlagen: auditwall-hook.mjs fehlt.');
  }

  log(`FERTIG → ${outExe}`);
  log('Start: dist\\AuditWall\\AuditWall.exe');
  log(
    'Hinweis: .exe ist nicht code-signiert (SmartScreen „Unbekannter Herausgeber"); ' +
      'das Explorer-Datei-Icon bleibt Electron-Standard (rcedit/electron-builder noetig). ' +
      'Fenster- und Taskbar-Icon zeigen das AuditWall-Icon zur Laufzeit.',
  );
}

paketieren().catch((fehler) => {
  process.stderr.write(`Paketierung fehlgeschlagen: ${String(fehler)}\n`);
  process.exitCode = 1;
});
