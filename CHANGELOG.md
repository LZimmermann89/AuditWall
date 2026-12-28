# Änderungshistorie

Alle nennenswerten Änderungen an AuditWall stehen in dieser Datei. Das Format orientiert sich an
[Keep a Changelog](https://keepachangelog.com/de/1.1.0/), die Versionsvergabe
an [Semantischer Versionierung](https://semver.org/lang/de/) (SemVer).

Die Kategorien pro Version: **Hinzugefügt**, **Geändert**, **Veraltet**,
**Entfernt**, **Behoben**, **Sicherheit**.

> Diese Datei steht, wie die übrige Dokumentation, unter
> [CC BY 4.0](./docs/LICENSE); der Quellcode unter Apache-2.0 (siehe `LICENSE`).

---

## Versionspolitik (SemVer)

Ab dem ersten öffentlichen Release gilt `MAJOR.MINOR.PATCH`:

- **MAJOR**: inkompatible Änderungen an einer **stabilen, öffentlich
  zugesicherten** Schnittstelle. Als solche gelten insbesondere:
  - das **Event-Schema** (`schema_version` in `events.jsonl`/Manifest),
  - das **Audit-Pack-Format** und seine Signatur-/Manifest-Struktur,
  - der **Verifikationsweg** (`auditwall verify`, `verify --pack`,
    `scripts/verify-release.mjs`) und das Checksummen-/Signaturformat,
  - die **CLI-Befehle** und ihre dokumentierten Exit-Codes.

  Das Feld `schema_version` wird davon unabhängig gepflegt, damit alte Akten lesbar und
  prüfbar bleiben.

- **MINOR**: abwärtskompatible neue Funktionen (z. B. weitere Adapter,
  zusätzliche Report-Formate, neue optionale Flags).
- **PATCH**: abwärtskompatible Fehlerbehebungen, Härtung, Doku.

Für jede Version gilt:

- **Kostenlos:** Keine Version führt Lizenzschlüssel, Konten, Telemetrie, Bezahlschranken
  oder Nutzungslimits ein. Ein Skript prüft das bei jedem Bau (siehe `FREE_FOREVER.md`).
- **Belegbare Aussagen:** Änderungen an einer Akte werden erkennbar, aber nicht unmöglich.
  AuditWall behauptet weder Vollständigkeit noch Einblick in die Gedanken des Modells.
- **Nachrechenbar:** SBOM und Checksummen sind je Release deterministisch
  (siehe `docs/REPRODUZIERBARKEIT.md`).

Wie ein Release entsteht, steht in [`docs/RELEASE.md`](./docs/RELEASE.md).

---

## [Unreleased]

## [1.1.1] - 2026-12-28

> Wer von 1.1.0 kommt, muss nichts neu eintragen. Bestehende Akten bleiben gültig und
> lesbar.

### Hinzugefügt

- Die README nennt „Bekannte Grenzen“: welche Agenten AuditWall sperren kann, welche es nur
  aufzeichnet und wie sich ein Hook abschalten lässt. Dazu kommen Hinweise zu Datenschutz,
  Betriebsrat und zum Ablageort über `AUDITWALL_HOME`.
- Der Bau sammelt die Lizenztexte aller mitgelieferten Pakete selbst ein. Die Texte liegen
  jetzt auch neben dem Hook der Desktop-App, und App und npm-Pakete enthalten `LICENSE` und
  `NOTICE` von AuditWall.

### Geändert

- Ausgaben, App und Dokumentation sprechen dich mit Du an und sind an vielen Stellen kürzer.
- Erklärungen und Berichte nennen eine geplante oder angefragte Aktion auch so. Bisher las
  sich der Satz, als hätte der Agent sie schon ausgeführt.
- `auditwall verify` sagt genauer, was geprüft ist: Hash-Kette und verankerte Dateien.
  Signiert wird erst das Audit-Pack aus `auditwall export`.
- Die Wartezeit je Werkzeug-Aufruf steht jetzt mit realistischen Werten in App und
  Dokumentation: etwa 150 bis 500 ms, je nach Rechner und Auslastung. Bisher standen dort
  kleinere Werte.
- Das Feld-Mapping des Forensik-Exports sagt, dass AuditWall CEF und OpenTelemetry nicht
  erzeugt.
- Die Handreichung zu Artikel 12 der KI-Verordnung nennt, ab wann er gilt.

### Behoben

- `auditwall report` überschrieb `session.md` auch bei abgeschlossenen Akten. Hatte eine
  andere Version die Datei geschrieben, passte ihr Hash danach nicht mehr zum Manifest, und
  `auditwall verify` meldete die Akte als ungültig. Die Datei bleibt jetzt in diesem Fall
  unverändert.
- Das Windows-Setup (`install/auditwall-setup.ps1`) brach unter Windows PowerShell 5.1 beim
  Einlesen mit einem Fehler ab.
- Die Demo (`npm run demo`) schrieb Namenskürzel und Temp-Pfad des eigenen Rechners in die
  Beispiele. Sie nutzt jetzt feste Werte.

## [1.1.0] - 2026-12-26

> Nach dem Aktualisieren einmal `auditwall install claude` ausführen. Erst dann
> sind die Ereignisse `ConfigChange` und `PermissionDenied` eingetragen.
>
> Wer Codex nutzt: einmal `auditwall install codex` ausführen und den Einträgen in
> Codex mit `/hooks` vertrauen. Mit den bisherigen Einträgen hat Codex nichts
> aufgezeichnet (siehe „Behoben“).
>
> Akten dieser Version enthalten den neuen Ereignistyp `approval.requested` und
> neue Felder.
> Version 1.0.0 kann sie nicht vollständig lesen. Prüfe sie mit derselben oder einer
> neueren Version.

### Hinzugefügt

- Abgeschaltete Aufzeichnung wird sichtbar: Schaltet eine Änderung der
  Einstellungen die Hooks in einer laufenden Claude-Code-Sitzung ab, steht das
  als letzter Eintrag in der Akte. `auditwall doctor` meldet eingetragene, aber
  abgeschaltete Hooks als Fehler und fehlende Ereignisse als Warnung.
- Berichte und App nennen zu jeder auffälligen Aktion den belegten Ausgang:
  ausgeführt, nach Rückfrage ausgeführt, mit Fehler beendet, gesperrt, abgelehnt
  oder kein Ergebnis aufgezeichnet.
- Neue Felder in der Akte: Aktion der Regelprüfung und ob sie bindend war
  (`policy`), Kennung des Werkzeugaufrufs (`tool.use_id`) und die Fehlermeldung
  gescheiterter Aufrufe.
- Der Anlass eines Sitzungsbeginns steht in der Akte: neu gestartet, fortgesetzt,
  nach dem Verdichten, nach dem Leeren oder als Abzweigung (`start.source`).
- Wird eine abgeschlossene Sitzung fortgesetzt, verweist die neue Akte auf die frühere
  und verankert deren letzten Hash in ihrer Kette. `auditwall verify` prüft alle
  früheren Akten mit, App und Bericht weisen auf sie hin.
- Der Audit-Readiness-Report weist Sperrregeln aus, die beim Agenten ohne Wirkung
  blieben.
- Sperren wirken jetzt auch bei Codex und Gemini CLI, Rückfragen auch bei Gemini CLI.
  Codex kennt vor einem Aufruf keine Rückfrage; dort erscheint eine Warnung, und in
  der Akte steht die Entscheidung als nicht durchgesetzt. Kommandos, die sich nicht
  vollständig prüfen lassen, werden bei Codex gesperrt.
- Jede Aktion nennt die Dateien, die sich während ihr geändert haben: neu, geändert oder
  gelöscht (`git.files`). Die App zeigt sie beim Ereignis.
- Rückfrage, bevor der Agent etwas veröffentlicht (`npm publish`, `docker push`,
  `gh release create`), in einem Online-Dienst ändert oder löscht (Supabase, GitHub),
  Container-Daten löscht, einen Container mit Zugriff auf den Rechner startet oder in Git
  Zweige und Commits endgültig verwirft. Weitere Werkzeuge lassen sich in `policy.json`
  ergänzen.
- Codex: Bitten um Freigabe, sichtbare Antworten, Subagenten und die Kennung je
  Aufruf stehen in der Akte. `CODEX_HOME` wird beachtet.

### Sicherheit

- Der überwachte Agent kann seine Akten nicht mehr mit einem einfachen Befehl
  ändern oder löschen, und der private Signaturschlüssel ist für ihn gesperrt.
  Eingriffe in die Hook-Einstellungen und unklare Zugriffe auf den Ablageordner
  führen zur Rückfrage.
- Das Lesen von Geheimnisdateien (`cat .env`) löst eine Rückfrage aus. Bisher galt
  das nur für das Schreiben, obwohl die Dokumentation beides zusagte.
- Pakete mit bekannten Lücken erneuert: zod 4.6.7, Electron 45.8.2 sowie die
  Entwicklungswerkzeuge. Die Desktop-App braucht damit macOS 13 oder neuer.
- Schreiben außerhalb des Projekts war über eine Variable möglich
  (`D=/anderer/ordner; echo x > $D/datei`) und bei vielen Programmen gar nicht erkannt,
  darunter `sed -i`, `cp -t`, `tar -C`, `unzip -d`, `mkdir`, `ln` und `curl -o`. Kommandos
  hinter `npx`, `pnpm exec` und ähnlichen prüfen jetzt alle Regeln.
- Kurze und einfache Passwörter werden ersetzt, sobald ein Name oder die Befehlszeile sie
  verrät: `mysql -p…`, `--password …`, `curl -u name:…`, `echo … | sudo -S`,
  `PGPASSWORD=…`, `Authorization: …`, `password: …` in YAML und kurze Werte unter
  JSON-Schlüsseln wie `password`. Bisher kamen sie im Klartext in die Akte. Akten früherer
  Versionen können solche Passwörter enthalten; bewahre sie entsprechend auf.
- Akten und Einstellungen kann nur noch der Benutzer lesen, der sie angelegt hat (Ordner
  `0700`, Dateien `0600`). Bisher konnte sie auf gemeinsam genutzten Rechnern jeder
  angemeldete Benutzer öffnen. Vorhandene Ablagen werden beim nächsten Ereignis, beim
  Start der App oder mit `auditwall doctor` geschlossen.
- Tokens weiterer Anbieter werden an ihrem Anfang erkannt, darunter Stripe, Supabase,
  GitLab, npm, Hugging Face und Google.
- Eine Zeile aus sehr vielen Leerzeichen konnte die Redaktion minutenlang aufhalten.
- Installationsskripte fremder Pakete sind mit aktuellem npm gesperrt, und die Bausteine der
  GitHub-Prüfung sind auf einen Commit festgelegt.

### Geändert

- Der Schnellstart führt vom Herunterladen bis zur ersten geprüften Aufzeichnung.
- `auditwall doctor` prüft auch die Hooks von Gemini CLI, und `auditwall install gemini`
  ersetzt Einträge, deren Programm oder Skript es nicht mehr gibt.
- Die Desktop-App für macOS hat die Kennung `de.der-ki-auditor.auditwall`.
- Die App enthält die Lizenztexte der Pakete, die sie verwendet, samt Electron und
  Chromium.

### Behoben

- `auditwall install` meldete „Fertig“, auch wenn der Befehl `auditwall` nicht im Suchpfad
  lag. Die Hooks starteten dann nie, und nichts wurde aufgezeichnet. `install` und `doctor`
  melden das jetzt als Fehler und nennen den fehlenden Schritt. Der Kurzbefehl per `alias`
  aus der Offline-Anleitung genügte nie, sie nennt jetzt den richtigen Weg.
- `auditwall sessions` kürzt lange Session-IDs, und kein anderer Befehl nahm die gekürzte Form
  an. Jetzt genügt überall ein eindeutiger Anfang ab vier Zeichen.
- Zwischendateien in `/tmp` galten als Ausbruch aus dem Projekt und wurden gesperrt, auf
  macOS auch als Produktionspfad gemeldet. Claude Code legt seinen eigenen Arbeitsordner dort
  an. Schreiben ist dort jetzt frei, Löschen führt weiter zur Rückfrage oder Sperre.
- `git restore`, `git checkout -- <datei>` und `git checkout -f` verwerfen Änderungen genauso
  wie `git checkout .` und führen jetzt auch zur Rückfrage.
- Wurde ein Skript mit einer Datei als Argument gestartet, las die Prüfung diese Datei als
  Shell-Befehle und meldete Gefahren, die es nicht gab.
- Dateibelege schrieben einer Aktion alles zu, was seit dem letzten Commit geändert war,
  auch früher und von Hand Geändertes. Neue Dateien fehlten. Jetzt vergleicht AuditWall den
  Stand vor und nach der Aktion, und der Beleg sagt in den ersten Zeilen, was er zeigt.
  Belege früherer Versionen zeigen weiter alles seit dem letzten Commit.
- Der Diff-Viewer der App zeigte statt der Diffs nur „Ungültige Anfrage“.
- Der Hook wurde mit jeder Aktion langsamer, weil er jedes Mal die ganze Akte las und
  `session.md` neu schrieb. Nach 2.000 Aktionen kostete das gut 150 ms je Aufruf. Jetzt
  bleibt der Aufwand gleich, und `session.md` entsteht beim Ende der Sitzung oder mit
  `auditwall report`. Exportpakete enthalten die Timeline auch bei laufenden Sitzungen.
- Sehr lange Claude-Sitzungen (ab etwa 30.000 Ereignissen) blieben offen, weil Claude Code
  den Hook am Sitzungsende nach 1,5 Sekunden abbricht. Er hat jetzt 30 Sekunden. Nach dem
  Update einmal `auditwall install claude` ausführen.
- Nach dem Verschieben der App oder dem Entfernen einer Node-Fassung endete die Aufzeichnung,
  und App und `auditwall doctor` meldeten den Hook weiter als aktiv. Die App prüft das jetzt
  bei jedem Start und trägt die Hooks auf Knopfdruck neu ein, `doctor` meldet einen Fehler,
  und `auditwall install claude` oder `codex` ersetzt den Eintrag.
- Aus dem Finder gestartet fand die App Node.js nicht, wenn es über Homebrew, Volta, nvm oder
  fnm installiert war. Sie sucht jetzt auch dort, prüft die Version und zeigt den Fund. Lässt
  sich kein Hook eintragen, steht der Grund in der Einrichtung; bisher schloss sich das Popup,
  als liefe die Aufzeichnung.
- Eine Sitzung zerfiel in mehrere Akten, wenn der Agent das Gespräch verdichtete, den
  Ordner wechselte oder mehrere Hooks gleichzeitig aufrief. Die erste Akte blieb dabei
  offen. Zugeordnet wird jetzt nach der Session-ID.
- Gab es zu einer Session-ID mehrere Akten, ließen sie sich in der App nicht öffnen und
  auf der Kommandozeile nur über den Pfad ansprechen.
- Codex zeichnete nichts auf: Die Einträge in `hooks.json` hatten eine Form, die Codex
  ohne Meldung übergeht. `auditwall install codex` ersetzt sie, `auditwall doctor`
  meldet sie als Fehler.
- Aufrufe von Gemini CLI wurden aufgezeichnet, aber kaum ausgewertet, weil seine
  Werkzeuge anders heißen. Regeln, Berichte, Erklärungen und Git-Belege behandeln die
  Werkzeuge aller Agenten jetzt nach ihrer Bedeutung. Bei Codex zählt ein Patch mit
  allen Dateien, die er ändert, und gilt nicht mehr als Kommando.
- Gescheiterte Shell-Befehle von Gemini CLI, gescheiterte Patches und MCP-Aufrufe von
  Codex stehen als Fehler in der Akte.
- Berichte bezeichneten jede Bitte um Freigabe als „verweigert“, auch wenn die
  Aktion danach lief. Bitten, Ablehnungen und Sperren sind jetzt getrennt, auch
  beim Auswerten älterer Akten.
- Team- und Audit-Readiness-Report zählen je Aktion. Bisher zählten Planung,
  Regelprüfung und Ergebnis einzeln.
- Ein Kommando, das mit einem Fehler endete, zählt als ausgeführt. Bisher fehlte es in
  der Zahl der ausgeführten Kommandos.
- Der Forensik-Export meldet geplante, angefragte und gesperrte Aktionen nicht mehr
  als Erfolg.
- Der Pfad zur Mitschrift des Agenten wurde als Geheimnis geschwärzt und als Fund
  gezählt.
- Lange Dateinamen, Bezeichner und Adressen galten oft als Geheimnis und fehlten dann in
  Befehlen und Ausgaben. Auch Zeitstempel konnten als Kartennummer gelten.
- Verweise wie `$DB_PASSWORD` oder `${{ secrets.X }}` bleiben lesbar. Sie zeigen, dass der
  Agent kein Geheimnis im Klartext benutzt hat.
- Der Netzwerk-Selbsttest der ausgelieferten App fand den eigenen Code nicht, prüfte null
  Dateien und meldete „bestanden“. Er liest jetzt den gebündelten Code samt Hook. Konnte
  eine Prüfung nicht alles sehen, heißt das Ergebnis „unvollständig“ und der Exit-Code ist
  1; unter Windows gilt das immer, weil dort die Socket-Prüfung fehlt. Wiederhole
  Ergebnisse, die mit der App früherer Versionen entstanden sind.
- `auditwall install claude` beachtet `CLAUDE_CONFIG_DIR`.
- Die App beachtet `CODEX_HOME`, wenn sie Codex anbindet und den Stand anzeigt.
- Beim ersten Start der App verdeckte die Frage nach der Aufzeichnung den
  Einrichtungs-Assistenten. Sie wartet jetzt, bis er geschlossen ist.
- Das Manifest nennt den Hash der Nutzer-Installation auch dann, wenn das Projekt
  eine eigene `settings.json` ohne AuditWall-Hooks hat.
- Einstellungen aus der App und eigene Regeln in `policy.json` wirken im Hook.
  Bisher galten dort immer die Standardregeln. `auditwall doctor` prüft die Datei.
- Die Zerlegung von Bash-Kommandos übersah Befehle hinter vollen Pfaden
  (`/usr/bin/sudo`), hinter `then`, `do`, `{` und `case`-Mustern, nach Kommentaren
  mit Apostroph, in Here-Dokumenten für eine Shell, in `eval "…"` und in
  geschachtelten Backticks. Ein neuer Leser geht jetzt wie eine Shell durch den
  Text. Auch ein Skript, das dasselbe Kommando schreibt und startet, wird
  mitgelesen.
- Pfeile und Umlenkungszeichen in Here-Dokumenten, regulären Ausdrücken und
  Anführungen gelten nicht mehr als Schreibziel. Das vermeidet unnötige Sperren
  und Rückfragen.

## [1.0.0] - 2026-07-16

Erstveröffentlichung. Da es die erste Version ist, sind praktisch alle Punkte
**Hinzugefügt**; sicherheitsrelevante Eigenschaften sind zusätzlich unter
**Sicherheit** hervorgehoben.

### Hinzugefügt

**Aufzeichnung und Beweiskette**

- Append-only-Ereignisprotokoll (`events.jsonl`) mit stabilem, versioniertem
  Event-Schema (`schema_version`).
- **Hash-Kette** über kanonisierte Ereignis-Bytes mit Genesis-Verankerung und
  Session-ID-Bindung; `manifest.json` mit Datei-Hashes aller Belege
  (`evidence/**` inklusive): nachrechenbar mit `auditwall verify`.
- Deterministische, menschenlesbare Timeline (`session.md`).

**Redaktion (Redaction by default)**

- Secret-Scanner mit drei Redaktionsmodi (1 Minimal, 2 Standard = Default,
  3 Vollbeleg mit lokal verschlüsseltem Rohdaten-Tresor); Funde werden ohne
  Rohwert in `redactions.jsonl` und als Evidenz-Bericht protokolliert.

**Erklärungen (belegbasiert)**

- Regelbasierte, deterministische Erklärungen aus ausschließlich beobachtbaren
  Quellen (Tool-Input, Exit-Code, Git-Diff, Dauer …): jede Erklärung nennt ihre
  Belegquellen. Keine erfundenen „Gedanken" des Modells.

**Policy Engine**

- Regeln, Klassifizierer und Risikobewertung. Bekannte Gefahren werden gesperrt (z. B.
  `rm -rf /`, `mkfs`, Schreiben außerhalb des Workspace), auch hinter bekannten Wrappern.
  Die Grenzen stehen in `docs/POLICY.md`.

**Adapter**

- **Claude-Code-Adapter**: Hook-Installer (`auditwall install claude`),
  Ereignis-Normalisierung, Git-Diff-Evidenz.
- **Codex-Adapter**: mit geringerer Abdeckung. Regeln werden protokolliert, aber nicht
  durchgesetzt.
- **Gemini-CLI-Adapter**: nutzt das synchrone Hook-System der Gemini CLI über `auditwall install gemini` und `auditwall hook --gemini`; Rohevents werden
  auf dasselbe Schema normalisiert (`agent.name = gemini-cli`). Grenze:
  Nur die synchronen Command-Hooks werden bedient; die modell-internen Hooks
  (BeforeModel/AfterModel/BeforeToolSelection) sind nicht abgedeckt.
- **Aider-Adapter**: `auditwall install aider` richtet die lokale Analytics-JSONL
  ein (Remote-Analytics per `analytics:false` AUS); der Befehl
  `auditwall import-aider <analytics.jsonl>` importiert sie nachträglich. Grenze: Aider
  bietet **keinen Hook**. Die Analytics enthalten nur **Metadaten** (Modell, Token, Dauer),
  **keinen Tool- oder Dateiinhalt** und **keine Session-ID** (sie wird aus der Reihenfolge
  abgeleitet).
- **MCP-Erfassung**: MCP-Tool-Argumente werden mitprotokolliert und darin
  enthaltene Secrets redigiert; die Grenze (Transport/URL/Shell-/FS-Umfang liefert
  der Hook nicht mit) ist dokumentiert.
- Doku zur Abdeckung: `docs/ADAPTER-ABDECKUNG.md`,
  `docs/ADAPTER-GEMINI-CLI.md`, `docs/ADAPTER-AIDER.md`.

**Export und Berichte**

- Signiertes **Audit-Pack** (`.zip`) mit eigenem ZIP-Writer (gegen Zip-Slip und
  Zip-Bomben gehärtet, deterministisch) und Ed25519-`manifest.sig`. Prüfbar auf jedem
  Rechner mit AuditWall über `auditwall verify --pack`, mit dem **Schlüssel-Fingerprint als
  Vertrauensanker**.
- **Management-Report** (eine HTML-Datei und PDF) mit entdoppelter Risiko-Zählung (gezählt werden nur erhöhte
  Regel-Prüfungen).
- **Forensik-/SIEM-Export** (ECS-JSONL + Hash-Manifest + Feld-Mapping).
- **Audit-Readiness-Report** (`auditwall readiness`).

**Desktop-App (Electron)**

- Gehärtete Shell (contextIsolation, sandbox, `app://`+CSP,
  Navigation-Lockdown), pfad-contained IPC, Preact-Renderer mit allen Views,
  Live-Aktualisierung mehrerer paralleler Sessions, Beleg-Ansicht.
- **Live-Monitor**: zeigt aktuell laufende Claude-Code-Sessions live
  (OS-Prozess-Erkennung, best-effort, Unix), mit **Projekt-Picker** (Aufzeichnung
  pro Repo an/aus), **Auto-Popup** bei einer neuen Session und **Auto-Öffnen** des
  Log-Ordners bei Sitzungsende; neue Navigationseinträge »Live-Monitor« und
  »Projekte«.

**macOS-Paketierung**

- **AuditWall.app**: `npm run app:package` erzeugt ein eigenständiges
  `dist/AuditWall.app` mit echtem Namen (Menü/Dock) und Hexagon-Icon, **ad-hoc
  signiert** (`codesign --sign -`). Ad-hoc-Signatur ist **kostenlos** (kein
  bezahltes Signing, keine Notarisierung); aus dem Netz geladen daher per
  Rechtsklick → Öffnen zu starten. Grenze: nur **macOS (Apple Silicon)**,
  Einzelplatz. Der Entwicklungsstart bleibt `npm run app:start`.

**CLI**

- Befehle: `ingest`, `hook` (inkl. `--codex`/`--gemini`),
  `install`/`uninstall` (claude|codex|gemini|aider), `import-aider`, `sessions`,
  `report`, `export`, `readiness`, `verify` (inkl. `--pack`), `selftest`,
  `doctor`: alle vollständig lokal, mit deutschen Meldungen und klaren
  Exit-Codes.

**Reproduzierbarkeit, Lieferkette & Release-Werkzeuge**

- Deterministische **SBOM** (CycloneDX 1.5) und SBOM-Hash.
- **Checksummen** im `sha256sum`-Format (`scripts/verify-checksums.mjs`).
- **Release-Signatur**: `scripts/sign-release.mjs` und `scripts/verify-release.mjs`
  signieren und prüfen `SHASUMS256.txt` mit Ed25519. Der Fingerprint lässt sich auf einem
  anderen Weg abgleichen; Alternativen (minisign, GPG) sind beschrieben. Siehe `docs/RELEASE.md`.
- **Installation ohne Netz** und Setup-Skripte
  (`install/auditwall-setup.{sh,command,ps1,cmd}`); siehe
  `docs/OFFLINE-INSTALLATION.md`.
- **Demo-Material** (`scripts/demo-session.mjs`, `npm run demo`): erzeugt offline
  und deterministisch Beispiel-Belege für Doku/Screenshots
  (`docs/beispiele/`).
- **Vorführungen und Prüfskripte**:
  - `npm run demo:tamper`: manipuliert eine Akte und zeigt, dass `verify` sie als
    **UNGÜLTIG** erkennt, während die saubere Akte **GÜLTIG** bleibt.
  - `npm run verify:packaged-hook`: End-to-End-Prüfung über den paketierten Hook.
  - `npm run verify:headless`: kopflose Aufzeichnung/Prüfung (CI-tauglich).
  - Siehe `docs/CI-HEADLESS.md` und `docs/beispiele/tamper-demo.md`.

**Dokumentation (Deutsch, CC BY 4.0)**

- Bedienung, Datenschutz, KI-Transparenz, Netzwerk-Selbsttest, Audit-Readiness,
  Testleitfaden, Hash-Kette, Threat-Model, Reproduzierbarkeit, Policy,
  Adapter-Abdeckung u. a.; README mit zweisprachigem Free-Forever-Pledge.
- **Beweisgrenzen** (`docs/BEWEISGRENZEN.md`): was der Nachweis leistet und was nicht.
- **Einordnung EU-AI-Act Art. 12** (`docs/EU-AI-ACT-ART12.md`) und
  **SIEM/GRC-Brücke** (`docs/SIEM-GRC-BRUECKE.md`).

### Sicherheit

- **Kein Netz, kein Port, keine Telemetrie**: technisch abgesichert durch den
  Free-Forever-Guard (CI) und den Netzwerk-Isolationstest; Laufzeit-Kein-Port-
  Nachweis der App (`npm run app:test:runtime`).
- **Tamper-evident** (nicht tamper-proof): Änderungen an Kette, Belegen oder einem
  signierten Pack führen bei der Prüfung zu UNGÜLTIG. Die Grenzen stehen in
  `docs/THREAT-MODEL.md`, vorführen lässt es sich mit `npm run demo:tamper`.
- **Redaction by default** (Modus 2) hält Rohwerte von Secrets aus den Belegen
  heraus: einschließlich der erfassten MCP-Tool-Argumente; der Rohdaten-Export
  verlangt eine ausdrückliche Zweitbestätigung.
- **Minimale, geprüfte Lieferkette**: `npm audit` ohne hohe/kritische Funde,
  ausschließlich offizielle CI-Actions, deterministische SBOM.

---

<!--
Vorlage für künftige Versionen:

## [X.Y.Z] - JJJJ-MM-TT
### Hinzugefügt
### Geändert
### Behoben
### Sicherheit
-->
