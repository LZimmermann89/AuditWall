/**
 * Electron-Bootstrap von AuditWall.
 *
 * Sicherheitsschalter (alle aktiv):
 *   - contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true
 *   - Renderer lädt NUR lokale, gebündelte Assets über das eigene app://-Protokoll
 *   - strikte CSP als Response-Header (keine Remote-Quellen, kein unsafe-eval/-inline)
 *   - will-navigate + setWindowOpenHandler → alles Externe wird verweigert
 *   - KEIN HTTP-Server, KEIN offener Port, KEINE ausgehende Verbindung
 *   - kein Auto-Updater, kein crashReporter-Upload, keine Telemetrie
 *
 * Diese Datei importiert Electron und wird daher NICHT unter vitest geladen;
 * die gesamte Datenlogik liegt in electron-freien, getesteten Modulen.
 */

import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { app, BrowserWindow, protocol, session, shell } from 'electron';

import { resolveAuditRoot, schliesseAblage } from '@auditwall/audit-store';

import { registerAgentIpcHandlers } from './agent-register.js';
import { registerAgentLive } from './agent-live-register.js';
import type { AgentContext } from './agent-service.js';
import type { HookGrundlage } from './hook-command.js';
import { registerIpcHandlers } from './ipc-register.js';
import { registerLiveWatch } from './live-register.js';
import { findeNode } from './node-interpreter.js';
import { spawnProcessScanner } from './process-scan.js';
import { registerSetupIpcHandlers } from './setup-register.js';
import {
  APP_INDEX_URL,
  APP_SCHEME,
  CONTENT_SECURITY_POLICY,
  istErlaubteNavigation,
  planeAppAnfrage,
} from './security.js';

/** Verzeichnis der gebündelten App-Assets (neben dieser Datei in app-dist/). */
const BUNDLE_DIR = path.dirname(fileURLToPath(import.meta.url));

// app:// als standard + secure Protokoll registrieren (ermöglicht saubere CSP
// mit 'self'). Muss VOR app.whenReady() geschehen.
protocol.registerSchemesAsPrivileged([
  {
    scheme: APP_SCHEME,
    privileges: {
      standard: true,
      secure: true,
      supportFetchAPI: false,
      corsEnabled: false,
      allowServiceWorkers: false,
      stream: true,
    },
  },
]);

/**
 * Bedient `app://bundle/<pfad>` ausschließlich aus dem lokalen Bundle-Ordner.
 * Pfad-contained: jeder `..`-Ausbruch wird abgewiesen (403), es werden keine
 * Dateien außerhalb von app-dist gelesen.
 */
async function handleAppRequest(request: Request): Promise<Response> {
  // Alle URL-/Pfad-/Containment-Entscheidungen trifft die electron-freie,
  // getestete Funktion planeAppAnfrage (fängt insbesondere URIError aus einer
  // fehlerhaft prozentkodierten URL ab). Hier bleibt nur der Dateizugriff.
  const plan = planeAppAnfrage(request.url, BUNDLE_DIR);
  if (plan.art === 'fehler') {
    const text =
      plan.status === 403 ? 'Verboten' : plan.status === 400 ? 'Ungültig' : 'Nicht gefunden';
    return new Response(text, { status: plan.status });
  }

  try {
    const inhalt = await readFile(plan.ziel);
    return new Response(new Uint8Array(inhalt), {
      status: 200,
      headers: {
        'Content-Type': plan.contentType,
        'Content-Security-Policy': CONTENT_SECURITY_POLICY,
        'X-Content-Type-Options': 'nosniff',
      },
    });
  } catch {
    return new Response('Nicht gefunden', { status: 404 });
  }
}

/** Härtet jeden erzeugten WebContents: keine Navigation/Fenster nach extern. */
function hardenWebContents(): void {
  app.on('web-contents-created', (_event, contents) => {
    contents.on('will-navigate', (event, url) => {
      if (!istErlaubteNavigation(url)) {
        event.preventDefault();
      }
    });
    contents.on('will-redirect', (event, url) => {
      if (!istErlaubteNavigation(url)) {
        event.preventDefault();
      }
    });
    contents.setWindowOpenHandler(() => ({ action: 'deny' }));
    contents.on('will-attach-webview', (event) => {
      event.preventDefault();
    });
  });
}

/**
 * Fenster-/Taskbar-Icon nur unter Windows: dort setzt Electron das Icon aus
 * dieser Option (das neben der gebündelten main.mjs liegende AuditWall.ico).
 * Unter macOS zählt die .icns im App-Bundle (die Option wird ignoriert), unter
 * Linux eine PNG. Fehlt die Datei, wird kein Icon gesetzt — Electron startet
 * ohne Warnung mit dem Standard-Icon.
 */
function fensterIconPfad(): string | undefined {
  if (process.platform !== 'win32') {
    return undefined;
  }
  const kandidat = path.join(BUNDLE_DIR, 'AuditWall.ico');
  return existsSync(kandidat) ? kandidat : undefined;
}

/** Erzeugt das einzige, gehärtete BrowserWindow. */
function createWindow(auditRoot: string, agentCtx: AgentContext): void {
  const iconPfad = fensterIconPfad();
  const fenster = new BrowserWindow({
    width: 1200,
    height: 800,
    minWidth: 800,
    minHeight: 600,
    title: 'AuditWall',
    backgroundColor: '#111417',
    ...(iconPfad !== undefined ? { icon: iconPfad } : {}),
    show: false,
    webPreferences: {
      preload: path.join(BUNDLE_DIR, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      nodeIntegrationInWorker: false,
      nodeIntegrationInSubFrames: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      experimentalFeatures: false,
      webviewTag: false,
      spellcheck: false,
    },
  });

  fenster.once('ready-to-show', () => fenster.show());

  // Live-Beobachtung dieses Fensters: der Watcher wird erst aktiv, wenn der
  // Renderer abonniert, und beim Zerstören des Fensters sauber abgebaut.
  registerLiveWatch(fenster.webContents, auditRoot);

  // LIVE-Agent-Funktionen dieses Fensters: periodischer Poller der laufenden
  // Sessions + Auto-Öffnen/Ereignis bei Sitzungsende (sauberer Teardown beim
  // Zerstören des Fensters).
  registerAgentLive(fenster.webContents, agentCtx);

  void fenster.loadURL(APP_INDEX_URL);
}

app.whenReady().then(() => {
  protocol.handle(APP_SCHEME, handleAppRequest);

  // Zusätzlich die CSP über alle Antworten der Standard-Session erzwingen
  // (Defense-in-depth neben dem Protokoll-Header).
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [CONTENT_SECURITY_POLICY],
      },
    });
  });

  // Jegliche Berechtigungsanfrage (Kamera, Standort, Benachrichtigungen …)
  // wird abgelehnt — die App braucht keine.
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, cb) => cb(false));

  hardenWebContents();
  const auditRoot = resolveAuditRoot(process.env);
  schliesseAblage(auditRoot);
  registerIpcHandlers({
    root: auditRoot,
    beleg: {
      productVersion: app.getVersion(),
      installationsPfad: app.getAppPath(),
      home: os.homedir(),
      cwd: process.cwd(),
      codexHome: process.env['CODEX_HOME'],
      buildHash: null,
      // Die SBOM wird beim App-Build (scripts/build-app.mjs) neben die
      // gebündelte main.mjs kopiert; ihr Hash erscheint in der Beleg-Ansicht.
      sbomFile: path.join(BUNDLE_DIR, 'sbom.cdx.json'),
    },
  });

  // PRIVILEGIERTE Setup-IPC. ALLE sicherheitsrelevanten Werte
  // werden HIER im Main fixiert und NIE aus Renderer-Eingaben abgeleitet:
  //   - home/cwd    → Ziel-Pfade der settings.json/hooks.json (in den Installern),
  //   - nodePath    → ein echtes Node (process.execPath ist hier die App selbst).
  //                   Findet sich keines, wird kein Hook geschrieben.
  //   - hookScript  → gebündeltes hooks/auditwall-hook.mjs (absolut). Es liegt im
  //                   Repo-Layout eine Ebene über dem App-Bundle (app-dist/..).
  // Setup-Wizard und Projekt-Aufzeichnung teilen sich diese Werte.
  const hookGrundlage: HookGrundlage = {
    ...findeNode({
      execPath: process.execPath,
      istElectron: process.versions.electron !== undefined,
      pathVar: process.env['PATH'] ?? process.env['Path'],
      home: os.homedir(),
      platform: process.platform,
    }),
    hookScriptPath: path.join(BUNDLE_DIR, '..', 'hooks', 'auditwall-hook.mjs'),
  };

  registerSetupIpcHandlers({
    root: auditRoot,
    home: os.homedir(),
    cwd: process.cwd(),
    codexHome: process.env['CODEX_HOME'],
    ...hookGrundlage,
  });

  // PRIVILEGIERTE Agent-IPC (OS-Prozess-Erkennung + Projekt-Aufzeichnung +
  // Log-Ordner). ALLE sicherheitsrelevanten Werte werden HIER fixiert:
  //   - scanner  → reale, read-only OS-Prozess-Erkennung (feste Binaries, keine Shell),
  //   - openPath → shell.openPath, aber der Agent-Service übergibt ihm NUR einen
  //                bereits contained geprüften Pfad INNERHALB der Audit-Wurzel,
  //   - hookGrundlage → das fest berechnete Hook-Kommando (Projekt-Scope).
  const agentCtx: AgentContext = {
    root: auditRoot,
    ...hookGrundlage,
    scanner: spawnProcessScanner,
    openPath: (dir) => {
      // shell.openPath liefert ein Promise<string>; Ergebnis verworfen
      // (der Agent-Service meldet dem Renderer nur { opened: boolean }).
      void shell.openPath(dir);
    },
  };
  registerAgentIpcHandlers(agentCtx);

  createWindow(auditRoot, agentCtx);

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow(auditRoot, agentCtx);
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
