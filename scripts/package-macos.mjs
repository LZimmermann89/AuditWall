#!/usr/bin/env node
/**
 * Verpackt die Electron-Desktop-App zu einem eigenständigen, startbaren
 * **AuditWall.app** — mit echtem Namen (Menü/Dock) und Hexagon-Icon.
 *
 * OHNE BEZAHLTES CODE-SIGNING / OHNE NEUE DEPENDENCIES / OHNE NETZ:
 *  - Es wird die bereits vorhandene `node_modules/electron/dist/Electron.app`
 *    als Laufzeit-Vorlage kopiert (kein Download). `npm ci` legt sie nicht an;
 *    das macht einmalig `npx install-electron --no`.
 *  - Nur `esbuild` (bereits devDep) bündelt den eigenständigen Aufzeichnungs-Hook.
 *  - Am Ende wird AD-HOC signiert (`codesign --sign -`) — das ist KOSTENLOS und
 *    auf Apple Silicon NÖTIG, damit macOS das (nach dem Umbau ungültig signierte)
 *    Bundle überhaupt startet. Es ist KEIN bezahltes Apple-Developer-Signing und
 *    KEINE Notarisierung: Aus dem Netz geladen zeigt macOS weiter „nicht
 *    verifiziert" → Rechtsklick → Öffnen.
 *
 * Das gebündelte `app-dist/main.mjs` ist dank esbuild (external: nur 'electron')
 * self-contained — es werden KEINE node_modules ins Bundle kopiert.
 *
 * Aufruf: `npm run app:package` → Ergebnis: `dist/AuditWall.app`.
 */

import { spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { buendleHook } from './hook-buendel.mjs';
import { lizenzBeilegen } from './lizenz-beilegen.mjs';

const APP_NAME = 'AuditWall';
const BUNDLE_ID = 'de.der-ki-auditor.auditwall';

const hier = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(hier, '..');
const electronApp = path.join(repo, 'node_modules', 'electron', 'dist', 'Electron.app');
const appDist = path.join(repo, 'app-dist');
const icns = path.join(repo, 'resources', `${APP_NAME}.icns`);
const distDir = path.join(repo, 'dist');
const outApp = path.join(distDir, `${APP_NAME}.app`);

function version() {
  try {
    return JSON.parse(readFileSync(path.join(repo, 'package.json'), 'utf8')).version ?? '1.0.0';
  } catch {
    return '1.0.0';
  }
}

function log(msg) {
  process.stdout.write(`[package] ${msg}\n`);
}

function lauf(bin, args, opts = {}) {
  const res = spawnSync(bin, args, { stdio: 'inherit', ...opts });
  if (res.status !== 0) {
    throw new Error(`${bin} ${args.join(' ')} → Exit ${res.status ?? 'null'}`);
  }
  return res;
}

/** PlistBuddy: Schlüssel setzen (existiert nicht → anlegen). */
function plistSet(plist, schluessel, wert, typ = 'string') {
  const set = spawnSync('/usr/libexec/PlistBuddy', ['-c', `Set :${schluessel} ${wert}`, plist]);
  if (set.status !== 0) {
    lauf('/usr/libexec/PlistBuddy', ['-c', `Add :${schluessel} ${typ} ${wert}`, plist]);
  }
}

async function paketieren() {
  // 0. Vorbedingungen ------------------------------------------------------
  if (process.platform !== 'darwin') {
    throw new Error('Dieses Skript verpackt AuditWall.app nur unter macOS.');
  }
  if (!existsSync(electronApp)) {
    throw new Error(
      `Electron-Vorlage fehlt: ${electronApp}\n` +
        'Bitte einmal `npx install-electron --no` ausführen (lädt die Electron-Laufzeit).',
    );
  }
  if (!existsSync(icns)) {
    throw new Error(`Icon fehlt: ${icns}`);
  }

  // 1. Frisches app-dist sicherstellen ------------------------------------
  log('baue app-dist frisch (npm run app:build) …');
  lauf('npm', ['run', 'app:build'], { cwd: repo });
  if (!existsSync(path.join(appDist, 'main.mjs'))) {
    throw new Error('app-dist/main.mjs fehlt nach app:build.');
  }

  // 2. Electron.app → dist/AuditWall.app (ditto erhält Bundle-Struktur) ----
  log('kopiere Electron-Laufzeit → dist/AuditWall.app …');
  rmSync(outApp, { recursive: true, force: true });
  mkdirSync(distDir, { recursive: true });
  lauf('ditto', [electronApp, outApp]);

  // 3. Ausführbare Datei umbenennen ---------------------------------------
  const macOsDir = path.join(outApp, 'Contents', 'MacOS');
  renameSync(path.join(macOsDir, 'Electron'), path.join(macOsDir, APP_NAME));

  // 4. Info.plist auf AuditWall umstellen ---------------------------------
  const plist = path.join(outApp, 'Contents', 'Info.plist');
  const v = version();
  plistSet(plist, 'CFBundleName', APP_NAME);
  plistSet(plist, 'CFBundleDisplayName', APP_NAME);
  plistSet(plist, 'CFBundleExecutable', APP_NAME);
  plistSet(plist, 'CFBundleIdentifier', BUNDLE_ID);
  plistSet(plist, 'CFBundleIconFile', `${APP_NAME}.icns`);
  plistSet(plist, 'CFBundleShortVersionString', v);
  plistSet(plist, 'CFBundleVersion', v);
  log(`Info.plist gesetzt (Name=${APP_NAME}, Version=${v}).`);

  // 5. Icon ablegen -------------------------------------------------------
  const resDir = path.join(outApp, 'Contents', 'Resources');
  cpSync(icns, path.join(resDir, `${APP_NAME}.icns`));
  rmSync(path.join(resDir, 'electron.icns'), { force: true });

  // 5b. Lizenzen von Electron und Chromium. Sie liegen neben der Vorlage, nicht in ihr.
  for (const datei of ['LICENSE', 'LICENSES.chromium.html']) {
    const ziel = datei === 'LICENSE' ? 'LICENSE.electron.txt' : datei;
    cpSync(path.join(path.dirname(electronApp), datei), path.join(resDir, ziel));
  }

  // 6. App-Ressourcen: Contents/Resources/app/ ----------------------------
  //    Electron lädt `Resources/app/` (vor default_app.asar). main.mjs ist
  //    self-contained; nur app-dist + der eigenständige Hook werden gebraucht.
  const appRoot = path.join(resDir, 'app');
  rmSync(appRoot, { recursive: true, force: true });
  mkdirSync(appRoot, { recursive: true });
  cpSync(appDist, path.join(appRoot, 'app-dist'), { recursive: true });
  lizenzBeilegen(appRoot);
  writeFileSync(
    path.join(appRoot, 'package.json'),
    `${JSON.stringify(
      { name: 'auditwall', productName: APP_NAME, version: v, main: 'app-dist/main.mjs' },
      null,
      2,
    )}\n`,
    'utf8',
  );

  // 6b. Eigenständigen Aufzeichnungs-Hook bündeln (self-contained) --------
  //     main.mjs sucht ihn unter <app-dist>/../hooks/auditwall-hook.mjs.
  log('bündle eigenständigen Aufzeichnungs-Hook (esbuild) …');
  await buendleHook(path.join(appRoot, 'hooks'));

  // 7. Ad-hoc signieren (KOSTENLOS, auf arm64 nötig) ----------------------
  log('signiere ad-hoc (codesign --sign -) …');
  lauf('codesign', ['--force', '--deep', '--sign', '-', outApp]);
  const pruef = spawnSync('codesign', ['--verify', '--verbose=2', outApp], { stdio: 'inherit' });
  if (pruef.status !== 0) {
    throw new Error('codesign --verify fehlgeschlagen.');
  }

  log(`FERTIG → ${outApp}`);
  log('Start: open dist/AuditWall.app  (aus dem Netz geladen: Rechtsklick → Öffnen)');
}

paketieren().catch((fehler) => {
  process.stderr.write(`Paketierung fehlgeschlagen: ${String(fehler)}\n`);
  process.exitCode = 1;
});
