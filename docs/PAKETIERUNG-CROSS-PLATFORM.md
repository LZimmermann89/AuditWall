# Paketierung: Skripte für macOS und Windows, Anleitung für Linux

**Stand:**

- **macOS (Apple Silicon):** als eigenständige App **gebaut und gestartet/geprüft**
  (`npm run app:package` → `dist/AuditWall.app`, ad-hoc signiert).
- **Windows:** es gibt einen dedizierten Packager `npm run app:package:win`
  (`scripts/package-windows.mjs` → `dist\AuditWall\AuditWall.exe`). Er **muss auf
  Windows laufen**, denn das npm-Paket `electron` lädt die win32-Runtime
  (`electron.exe`) nur **auf Windows** (`npx install-electron --no`). Auf macOS/Linux
  bricht das Skript mit einer Meldung ab. Auf Windows gestartet und erprobt ist die App
  bisher nicht.
- **Linux:** kein Skript, weiter unten steht eine Bauanleitung.

Für alle Plattformen gilt:

- **Kein Code-Signing mit Herausgeberzertifikat, keine Notarisierung.** Bundles sind
  unsigniert bzw. ad-hoc signiert. Aus dem Netz geladen zeigen macOS und Windows
  deshalb eine Warnung.
- Das gebündelte `app-dist/` ist self-contained (esbuild, `external: electron`);
  es werden keine `node_modules` mitgeliefert.
- Die Lizenztexte der gebündelten Pakete stehen in `app-dist/FREMDLIZENZEN.txt` und
  `hooks/FREMDLIZENZEN.txt`, `LICENSE` und `NOTICE` von AuditWall liegen daneben. Die
  Lizenzen von Electron und Chromium legen die Skripte dazu. Sie gehören bei jeder Weitergabe dazu.

---

## Weg A: electron-builder

`electron-builder` lädt das richtige Electron je Zielplattform, verpackt und
erzeugt gängige Formate, auch unsigniert.

1. Dev-Dependency ergänzen und installieren:
   ```bash
   npm i -D electron-builder
   ```
2. `npm run app:build` (erzeugt `app-dist/`), dann bauen **auf der Ziel-OS**:
   ```bash
   # Linux (auf Linux ausführen):  AppImage + tar.gz, unsigniert
   npx electron-builder --linux AppImage tar.gz
   # Windows (auf Windows ausführen): portable .exe, unsigniert
   npx electron-builder --win portable
   # macOS (Referenz): dmg/zip, ad-hoc
   npx electron-builder --mac dir
   ```
3. Minimal-Konfiguration (z. B. `electron-builder.yml`): Icon, App-ID, kein
   Signing:
   ```yaml
   appId: de.der-ki-auditor.auditwall
   productName: AuditWall
   directories: { output: dist }
   files: ['app-dist/**', 'hooks/**', 'package.json', 'LICENSE', 'NOTICE']
   linux: { target: [AppImage, tar.gz], icon: resources/AuditWall.icns, category: Development }
   win: { target: [portable], icon: resources/AuditWall.ico, signAndEditExecutable: false }
   mac: { target: [dir], identity: null } # identity:null = ad-hoc
   ```

**Abnahme (auf der Ziel-OS, nicht auf macOS möglich):** Bundle starten →
Fenster rendert → Live-Monitor/Views navigierbar; danach `npm run app:test:runtime`
sinngemäß auf der Plattform (kein offener Port). Erst dann gilt die Plattform als
„paketiert".

---

## Weg B (ohne neue Dependency): manuelles Bundle je Plattform

Dieser Weg ist für **macOS und Windows bereits als Skript umgesetzt** und braucht
keine zusätzliche Dependency (nur `esbuild`, bereits vorhanden):

- **macOS:** `npm run app:package` (`scripts/package-macos.mjs`).
- **Windows:** `npm run app:package:win` (`scripts/package-windows.mjs`), **auf
  Windows ausführen**. Das Skript baut `app-dist/` frisch, kopiert die win32-
  Electron-Runtime aus `node_modules/electron/dist/`, benennt `electron.exe` in
  `AuditWall.exe` um, legt `resources/app/` (mit `app-dist/`, `hooks/` und einer
  `package.json`) an und bündelt den eigenständigen Aufzeichnungs-Hook.
  **Grenzen ohne Zusatz-Tools:** kein Code-Signing (SmartScreen zeigt „Unbekannter
  Herausgeber") und kein umgesetztes Explorer-Datei-Icon der `.exe` (das braucht
  `rcedit`/electron-builder); das AuditWall-Fenster- und -Taskbar-Icon wird
  hingegen zur Laufzeit gesetzt (`BrowserWindow.icon` in `src/main/main.ts`,
  Windows-`.ico` aus `resources/AuditWall.ico`).

`scripts/package-macos.mjs`/`scripts/package-windows.mjs` zeigen das Muster
(Electron aus `node_modules` kopieren, umbenennen, Ressourcen + eigenständigen Hook
einlegen). Für **Linux** analog, mit dem **plattformeigenen Electron-Binary**:

1. Ziel-Electron bereitstellen: **Auf der Ziel-OS** nach `npm ci` einmal
   `npx install-electron --no` ausführen. Das lädt die zur Plattform passende
   Build-Variante nach `node_modules/electron/dist/`; `npm ci` allein legt sie
   nicht an, `npm run app:start` holt sie beim ersten Start nach. Genau dieses
   Verzeichnis dient, wie bei macOS `Electron.app`, als Laufzeit-Vorlage.
2. Vorlage kopieren, dann `app-dist/` + `hooks/` + eine `package.json`
   (`main: app-dist/main.mjs`) unter `resources/app/` einlegen (Linux/Windows
   nutzen `resources/app`, nicht das macOS-`Contents/Resources/app`).
   `LICENSE` und `LICENSES.chromium.html` von Electron bleiben neben dem Programm.
3. Umbenennen in `AuditWall` (Linux: das ELF-Binary; Windows: `AuditWall.exe`),
   Icon setzen.
4. **Kein** Info.plist/`codesign` (macOS-spezifisch): Linux braucht nur das
   Ausführbar-Bit, Windows kann optional ad-hoc/self-signed bleiben.

Weg A ist wartungsärmer; Weg B vermeidet die zusätzliche Dependency, ist aber pro
Plattform mehr Handarbeit.

---

## Prozess-Erkennung (Live-Monitor) je Plattform

Der Live-Monitor erkennt laufende Sessions best-effort über die Prozessliste:

- **macOS/Linux:** `pgrep`/`ps`/`lsof`. Auf Linux noch nicht von Anfang bis
  Ende erprobt.
- **Windows:** `pgrep`/`lsof` existieren nicht → **leeres** Ergebnis (kein
  Absturz). Der Prozess-Scan braucht das **Arbeitsverzeichnis eines fremden
  Prozesses**, um eine Sitzung einem Projekt zuzuordnen. Unter Windows ist das mit
  Bordmitteln (ohne native Abhängigkeit/PEB-Zugriff) nicht zuverlässig ermittelbar
  (`tasklist`/`Get-CimInstance Win32_Process` liefern Kommandozeile und
  Executable-Pfad, **nicht** das cwd). Der Live-Monitor bleibt dort
  deshalb leer, statt zu raten.

Die Aufzeichnung selbst betrifft das nicht: Der global
installierte Hook (`auditwall install claude`) zeichnet **jede** Claude-Sitzung
automatisch auf, und der Live-Monitor zeigt laufende Sitzungen über die
**Beobachtung des Log-Ordners** an (plattformneutral). Der Prozess-Scan ist nur die
Komfortfunktion „laufende, noch nicht aufgezeichnete Sitzung erkennen und Aufnahme
anbieten“.

Die **Aufzeichnung selbst** (Hooks + `verify`) ist plattformneutral und läuft
headless (siehe [`CI-HEADLESS.md`](./CI-HEADLESS.md)); offen
ist der Test der Desktop-App auf Windows und Linux.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
