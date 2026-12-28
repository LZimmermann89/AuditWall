# Bedienung: Einstieg, Installation und Alltag

Diese Anleitung führt Schritt für Schritt durch die tägliche Nutzung von
AuditWall: von der Installation über die erste auditierte Session bis zu den
wichtigsten CLI-Befehlen und der Desktop-App. Sie ist für alle, die mit Claude Code,
Codex, Gemini CLI oder Aider arbeiten, und setzt kein Vorwissen über AuditWall voraus.

Alles läuft **vollständig lokal**: kein Account, kein Login, kein Netzwerk, kein
offener Port, keine Telemetrie. Eine Datenbank brauchst du nicht: Die Daten liegen als
Dateien im lokalen Audit-Ordner (Standard `~/AuditWall`, frei wählbar über die
Umgebungsvariable `AUDITWALL_HOME`, siehe Abschnitt 8).

## 1. Voraussetzungen

- **Node.js ≥ 24** (lokal getestet mit v26). Prüfen mit `node --version`.
- Ein KI-Coding-Agent, den AuditWall mitschneiden soll: **Claude Code** (volle
  Abdeckung), **Codex** oder **Gemini CLI** (mit einzelnen Lücken) oder
  **Aider** (nur Metadaten, kein Hook). Was jeder Adapter erfasst, steht
  in [`ADAPTER-ABDECKUNG.md`](./ADAPTER-ABDECKUNG.md).
- Für die Desktop-App zusätzlich eine grafische Oberfläche (macOS ab 13, Windows
  ab 10 oder Linux mit Display, jeweils 64 Bit).

Welche Fremdpakete AuditWall nutzt, steht in
[`ABHAENGIGKEITEN-UND-UPDATES.md`](./ABHAENGIGKEITEN-UND-UPDATES.md).

## 2. Einrichten und Diagnose

Im Ordner von AuditWall einmal ausführen:

```bash
npm ci                          # Abhängigkeiten holen, der einzige Schritt mit Netz
npm run build
npm install -g ./packages/cli   # stellt den Befehl »auditwall« bereit
```

Der letzte Schritt ist nötig, denn die Hooks der Agenten rufen `auditwall` auf. Der
Befehl zeigt auf diesen Ordner, er muss also liegen bleiben. Meldet npm fehlende
Schreibrechte, hilft ein eigener Ordner: `npm config set prefix ~/.npm-global` und
`~/.npm-global/bin` in den Suchpfad (`PATH`) aufnehmen.

Wie es ohne Netz geht, steht in
[`OFFLINE-INSTALLATION.md`](./OFFLINE-INSTALLATION.md). Danach folgt der Selbstcheck:

```bash
auditwall doctor
```

`doctor` prüft die Node-Version, legt bei Bedarf die Konfiguration (`config.json`
mit Redaktionsmodus 2 als Default) an, erzeugt das lokale Ed25519-Schlüsselpaar
(`private-key.pem`, Dateirechte 0600, verlässt nie den Rechner) und zeigt den
**Public-Key-Fingerprint** an. Notier dir diesen Fingerprint: Er
ist der Vertrauensanker für den Out-of-Band-Abgleich signierter Audit-Packs
(siehe [`TESTLEITFADEN.md`](./TESTLEITFADEN.md)).

## 3. Einen Agenten anbinden (Installation)

AuditWall klinkt sich als **Command-Hook** in den jeweiligen Agenten ein. Er
überschreibt dabei nichts: Bestehende Einstellungen und fremde Hooks bleiben
erhalten (Merge statt Ersetzen), vor jeder Änderung wird ein **Backup** angelegt,
und die Installation ist **idempotent**.

### Claude Code

```bash
auditwall install claude            # global: ~/.claude/settings.json
auditwall install claude --project  # alternativ: <Projekt>/.claude/settings.json
```

Meldet `install` am Ende »ACHTUNG«, fehlt der Befehl `auditwall` im Suchpfad. Dann
Abschnitt 2 nachholen, sonst wird nichts aufgezeichnet.

Ab der nächsten Session wird Claude Code auditiert. Bei jedem `PreToolUse` prüft
die Policy Engine den Befehl: bekannte Gefahren wie `rm -rf /` oder `mkfs` werden
**geblockt** (`deny`), Aktionen wie `git push` oder Zugriffe auf Secret-Dateien
lösen eine **Rückfrage** (`ask`) aus. Die Akten selbst darf der Agent nicht ändern.
Jede Entscheidung landet als `policy.decision` in der Akte. Details:
[`CLAUDE-ADAPTER.md`](./CLAUDE-ADAPTER.md) und [`POLICY.md`](./POLICY.md).

### Codex

```bash
auditwall install codex
```

Danach Codex starten, `/hooks` eingeben und den Einträgen von AuditWall vertrauen.
**Vorher führt Codex die Hooks nicht aus, und es wird nichts aufgezeichnet.** Nach
einer Aktualisierung, die Einträge ändert, fragt Codex erneut.

Sperren setzt Codex um. Eine Rückfrage kennt es an dieser Stelle nicht: Statt des
Dialogs erscheint eine Warnung, danach gelten die Freigaberegeln von Codex. Wer eine
solche Regel bindend haben will, stellt sie in `policy.json` auf `block`. Zu
Shell-Befehlen fehlt der Exit-Code, die Websuche erscheint nicht. Was genau erfasst
wird, steht in [`ADAPTER-ABDECKUNG.md`](./ADAPTER-ABDECKUNG.md).

### Gemini CLI

```bash
auditwall install gemini            # global: ~/.gemini/settings.json
auditwall install gemini --project  # alternativ: <Projekt>/.gemini/settings.json
```

Gemini CLI besitzt ein **echtes Hook-System**. AuditWall trägt seine Hooks in
`.gemini/settings.json` ein (Merge, Backup, idempotent, wie bei Claude); der
Agent ruft dann `auditwall hook --gemini` auf. Ab der nächsten Session werden
Prompts, Tool-Aufrufe (inklusive **MCP-Tool-Argumente**, Secrets werden
redigiert) und Policy-Entscheidungen protokolliert. Sperren und Rückfragen wirken vor
der Ausführung, Rückfragen in Fassungen ab März 2026.
Details: [`ADAPTER-GEMINI-CLI.md`](./ADAPTER-GEMINI-CLI.md).

### Aider

Aider hat **keinen** Hook. Deshalb sind es hier zwei Schritte: erst die
Config eintragen, dann Aiders lokale Analytics-Datei nachträglich importieren.

```bash
auditwall install aider                                   # Config: ~/.aider.conf.yml
# … in Aider arbeiten …
auditwall import-aider ~/.auditwall/aider-analytics.jsonl # Batch-Import
```

`install aider` setzt in `.aider.conf.yml` (Merge, Backup, idempotent) Aiders
belegte Flags: `analytics-log` (schreibt eine **lokale** JSONL) und
`analytics: false` (Aiders **Remote**-Analytics bleibt AUS: kein
PostHog/Mixpanel). Nach der Sitzung speist `import-aider <analytics.jsonl>` diese
JSONL in dieselbe Pipeline ein (Redaktion, Hash-Kette, `session.md`).
Eine Session-ID liefert Aider nicht, deshalb gruppiert AuditWall anhand von `cli session`,
`message_send` und `exit`.

Wichtig: Aiders Analytics-JSONL trägt **nur Metadaten**:
Modell, Token, Kosten, `edit_format`, Flags und den Grund für das Sitzungsende.
Sie enthält **keinen** Prompt-Text, **keine** LLM-Antwort, **keinen**
Shell-Befehl und **kein** Diff. Belegt ist also, _dass_ und _womit_
gearbeitet wurde, nicht der Inhalt. Sperren kann AuditWall bei Aider nichts. Details:
[`ADAPTER-AIDER.md`](./ADAPTER-AIDER.md).

### Prüfen und wieder entfernen

```bash
auditwall doctor              # sind die Hooks eingetragen, und können sie starten?
auditwall uninstall claude    # rückstandsfrei entfernen (Backup vorher)
auditwall uninstall codex
auditwall uninstall gemini
auditwall uninstall aider     # entfernt den verwalteten Block aus .aider.conf.yml
```

Der Hook ist **fail-open**: Scheitert die Protokollierung, bleibt die
Agent-Session unberührt. Eingegriffen wird nur, wenn eine Regel sperrt oder nachfragt.

## 4. Die erste auditierte Session

1. Agenten wie oben installieren.
2. Claude Code bzw. Codex ganz normal nutzen: Prompts stellen, Dateien ändern,
   Befehle ausführen lassen.
3. Nach der Arbeit die Session ansehen:

```bash
auditwall sessions            # alle lokalen Sessions auflisten
auditwall report <session>    # session.md regenerieren + Kurzzusammenfassung
auditwall verify <session>    # Hash-Kette + Manifest prüfen (Exit 1 bei Bruch)
```

`sessions` zeigt Datum, Workspace, Agent, Session-ID, Eventzahl, den Status der
Hash-Kette (gültig/ungültig) und ob die Session offen oder abgeschlossen ist. Lange
Session-IDs sind gekürzt; `report`, `verify`, `export` und `push` genügt der eindeutige Anfang
(mindestens vier Zeichen).
Zu einer Sitzung, die nach ihrem Abschluss fortgesetzt wurde, gibt es mehrere Akten.
Die Session-ID meint dann die jüngste, die übrigen nennt die Ausgabe mit Pfad;
`verify` prüft sie mit. `report` druckt Events, Risiken, Redaktionen und den Hash-Ketten-Status. Die
menschenlesbare Timeline liegt als `session.md` im Sessionordner. Sie entsteht, wenn die
Sitzung endet; für eine laufende Sitzung schreibt `report` einen Zwischenstand. Die
Beweiskraft haben `events.jsonl`, `hash-chain.jsonl` und `manifest.json`.

## 5. Was in einer Session aufgezeichnet wird

AuditWall protokolliert **beobachtbare, belegbare Handlungen**, nie die
internen „Gedanken“ des Modells (siehe [`KI-TRANSPARENZ.md`](./KI-TRANSPARENZ.md)):

- Prompts und sichtbare Agent-Antworten
- Tool-Aufrufe vor und nach der Ausführung, inklusive Fehlern
- Shell-Befehle und ob sie gescheitert sind, soweit der Agent es meldet
- Dateien, die sich während einer Aktion geändert haben, samt Diff als Beleg (unter
  `evidence/diffs/`, nur in Git-Projekten, siehe unten)
- Policy-Entscheidungen (erlaubt, nachgefragt, geblockt)
- Redaktionen erkannter Secrets, **nie das Secret selbst**

Secrets (API-Keys, private Schlüssel, `.env`-Werte …) werden **vor** dem
Speichern redigiert (Default: Redaktionsmodus 2). Jede Redaktion wird in
`redactions.jsonl` protokolliert, ohne den Rohwert. Details:
[`REDAKTION.md`](./REDAKTION.md).

### Was ein Dateibeleg zeigt

Vor jeder Aktion, die Dateien ändern oder Befehle ausführen kann, merkt sich
AuditWall den Stand des Git-Projekts. Danach vergleicht es. Der Beleg nennt nur, was
in dieser Zeit neu, geändert oder gelöscht wurde. Was du vorher von Hand geändert
hast, steht nicht darin. Das solltest du beim Lesen wissen:

- Der Beleg zeigt, was sich **während** der Aktion geändert hat. Wer es war, kann er
  nicht sagen: Änderst du zur selben Zeit selbst eine Datei, steht sie auch darin.
- War eine Datei schon vorher geändert und nicht eingecheckt, enthält ihr Diff auch
  diese früheren Änderungen. Solche Dateien sind gekennzeichnet.
- Dateien mit Zugangsdaten (`.env`, Schlüssel), Binärdateien und neue Dateien über
  256 KB nennt der Beleg, zeigt ihren Inhalt aber nicht.
- Von Git ausgeschlossene Dateien (`.gitignore`) und Orte außerhalb des Projekts
  fehlen. Ohne Git-Projekt gibt es keinen Dateibeleg.
- Fehlt der Stand vor der Aktion, zeigt der Beleg alles seit dem letzten Commit und
  sagt das in den ersten Zeilen. In Akten älterer Versionen war das immer so.
- Im Minimalmodus steht nur die Anzahl der Dateien in der Akte.

## 6. Wichtigste CLI-Befehle im Überblick

| Befehl                        | Zweck                                                        |
| ----------------------------- | ------------------------------------------------------------ |
| `auditwall doctor`            | Diagnose, Schlüssel-Fingerprint, Hook-Status                 |
| `auditwall install claude`    | Claude Code anbinden (`--user`/`--project`)                  |
| `auditwall install codex`     | Codex anbinden, danach dort mit `/hooks` vertrauen           |
| `auditwall install gemini`    | Gemini CLI anbinden (`--user`/`--project`)                   |
| `auditwall install aider`     | Aider anbinden (Config statt Hook)                           |
| `auditwall import-aider <j>`  | Aiders Analytics-JSONL nachträglich importieren (Batch)      |
| `auditwall uninstall <ziel>`  | Adapter rückstandsfrei entfernen (claude/codex/gemini/aider) |
| `auditwall sessions`          | lokale Sessions auflisten                                    |
| `auditwall report <session>`  | `session.md` regenerieren + Kurzzusammenfassung              |
| `auditwall verify <session>`  | Hash-Kette + Manifest prüfen (Exit 1 bei Manipulation)       |
| `auditwall export <session>`  | signiertes Audit-Pack `.zip` erzeugen (siehe unten)          |
| `auditwall verify --pack <p>` | ein exportiertes Audit-Pack prüfen                           |
| `auditwall readiness`         | Audit-Readiness-Report erzeugen                              |
| `auditwall selftest`          | Netzwerk-Selbsttest (komplett offline)                       |
| `auditwall ingest`            | ein einzelnes Event von stdin aufnehmen (Hook-/Testpfad)     |

Alle Befehle, Flags, das Rohformat für `ingest` und die Exit-Codes stehen
ausführlich in [`packages/cli/README.md`](../packages/cli/README.md).

### Export und Weitergabe

```bash
auditwall export <session>                 # signiertes Audit-Pack (redigiert)
auditwall export <session> --report        # zusätzlich Management-Report (HTML/PDF)
auditwall export <session> --siem          # zusätzlich Forensik-/SIEM-Export (ECS-JSONL)
auditwall verify --pack <pack.zip>         # auf einem anderen Rechner prüfen
```

Das Audit-Pack enthält Manifest, Ed25519-Signatur, Events, Hash-Kette,
Redaktions- und Policy-Protokoll sowie den Beleg-Baum. `verify --pack` prüft es
**ohne** Installation gegen den mitgelieferten Fingerprint. Wie man daraus ein
Audit-Playbook macht, steht in [`AUDIT-READINESS.md`](./AUDIT-READINESS.md).

## 7. Desktop-App AuditWall

Neben der CLI gibt es eine gehärtete **Electron-Desktop-App** namens
**AuditWall** (kein Port, `contextIsolation`/`sandbox` aktiv, strikte CSP). Sie
liest denselben lokalen Audit-Ordner und aktualisiert sich **live**, während
Sessions laufen, auch mehrere parallele Claude-Code-Sessions nebeneinander.

Die App bietet elf Ansichten: Session-Liste, **Live-Monitor**, **Projekte**,
Session-Timeline, Event-Detail, Diff-Viewer, **Beleg-Ansicht**,
**Netzwerk-Selbsttest**, Policy-Editor, Export-Center und **Audit-Readiness**.
Manipulierte Sessions werden als „Hash-Kette ungültig" markiert. Die
App **sendet keine Daten** und benötigt kein Netzwerk; der Kein-Port-Nachweis
lässt sich zur Laufzeit belegen (siehe
[`NETZWERK-SELBSTTEST.md`](./NETZWERK-SELBSTTEST.md)).

### Starten (aus dem Repository)

```bash
npm run app:build   # Renderer + Main nach app-dist/ bauen
npm run app:start   # App starten (electron .)
```

Beim ersten Start lädt Electron seine Laufzeit herunter; `npm ci` legt sie nicht an.
Ohne Start geht das mit `npx install-electron --no`.

### Als eigenständige App paketieren (macOS)

Wer die App ohne Terminal starten möchte, baut sich ein eigenständiges
**AuditWall.app**:

```bash
npm run app:package   # Ergebnis: dist/AuditWall.app
```

Das Skript kopiert die bereits vorhandene Electron-Laufzeit (**kein** Download;
fehlt sie, nennt es den Befehl dafür),
bündelt den eigenständigen Aufzeichnungs-Hook, vergibt echten Namen (Menü/Dock)
und ein Hexagon-Icon und signiert das Bundle am Ende **ad-hoc**
(`codesign --sign -`). Gut zu wissen:

- Diese Paketierung läuft **nur unter macOS** (getestet auf Apple Silicon).
- Die Ad-hoc-Signatur ist **kostenlos** und auf Apple Silicon nötig, damit das
  umgebaute Bundle überhaupt startet. Sie ist **keine** Signatur mit einem
  Apple-Entwicklerkonto und **keine** Notarisierung.
- Aus dem Netz geladen zeigt macOS deshalb weiterhin „nicht verifiziert":
  Öffnen per **Rechtsklick → Öffnen** (einmalig bestätigen). Lokal gebaut und
  gestartet tritt das nicht auf.
- Die App gehört zuerst in den Ordner „Programme“. Aus dem Download-Ordner startet macOS sie
  von einem vorläufigen Ort; dort trägt AuditWall keinen Hook ein und sagt, was zu tun ist.

### Womit der Hook läuft

Der Hook braucht ein installiertes **Node.js ab Version 24**. Die App sucht es im Suchpfad und
an den üblichen Orten: Homebrew, `/usr/local/bin`, MacPorts, Volta, nvm und fnm. Welches sie
gefunden hat, steht in der **Einrichtung** unter »Aufzeichnung aktivieren«. Fehlt es oder ist
es zu alt, steht dort der Grund, und es wird kein Hook eingetragen.

Der Eintrag beim Agenten nennt feste Pfade zu Node.js und zur App. Wird eines davon
verschoben, umbenannt oder entfernt, zeichnet der Hook nichts mehr auf, und der Agent
arbeitet trotzdem weiter. Die App prüft das bei jedem Start. Oben erscheint dann »Die
Aufzeichnung ist unterbrochen« mit dem Knopf **»Hooks neu eintragen«**. Auf der Befehlszeile
zeigt `auditwall doctor` den Fehler, und `auditwall install claude` oder `auditwall install
codex` ersetzt den Eintrag. In Codex danach einmal mit `/hooks` zustimmen.

### Live-Monitor: laufende Sessions sehen

Der Navigationseintrag **»Live-Monitor«** zeigt die **aktuell laufenden**
Claude-Code-Sessions in einer Tabelle mit Status („läuft gerade"), Projekt und
Aufzeichnungsstand. Erkannt werden sie **best-effort über die Prozessliste**
(Unix). Diese Heuristik kann Sessions übersehen oder fremde Prozesse
anzeigen, sie ist ein **Hinweis, kein Beweis**. Läuft gerade nichts (oder sieht
die Heuristik es noch nicht), sagt die Ansicht das ausdrücklich.

Startet eine **neue** Session, blendet die App automatisch ein **Popup** ein
(»Neue Claude-Code-Session erkannt«) und fragt, ob dieses Projekt aufgezeichnet
werden soll. Zur Auswahl stehen **»Ja, dieses Projekt aufzeichnen«**, **»Nicht
jetzt«** oder **»Nie für dieses Projekt«** (merkt sich das Projekt dauerhaft als
ignoriert). Die Aufzeichnung greift ab der nächsten Aktion, **nicht
rückwirkend**.

### Projekte: Aufzeichnung pro Projekt an/aus

Der Eintrag **»Projekte«** ist der Projekt-Picker: Für jedes erkannte Projekt
(eigene Karte, laufende Sessions tragen ein »läuft gerade«-Abzeichen) lässt sich
die Aufzeichnung per Schalter **einzeln ein- und ausschalten**. Ein neu
aktivierter Schalter greift **ab der nächsten Aktion** bzw. spätestens nach einem
Neustart der Session. Die schon gelaufenen Aktionen einer bereits laufenden
Session fehlen also.

Ganz unten steuert der Schalter **»Log-Ordner bei Sitzungsende automatisch
öffnen«** (Default: an), ob die App den Log-Ordner der Session automatisch im
Dateimanager öffnet, sobald eine aufgezeichnete Session abgeschlossen ist. Es
wird ausschließlich ein Ordner **innerhalb der lokalen Audit-Akte** geöffnet,
nichts verlässt den Rechner.

## 8. Datenablage

```text
~/AuditWall/                               (bzw. $AUDITWALL_HOME)
├── .auditwall/                             globale Konfiguration
│   ├── config.json                         Redaktionsmodus (Default 2), Workspace
│   ├── policy.json                         Regelwerk
│   ├── public-key.pem                      Ed25519 (Fingerprint: auditwall doctor)
│   └── private-key.pem                     verlässt nie den Rechner
└── <workspace>/sessions/<YYYY-MM-DD>/<timestamp>-<agent>-<id>/
    ├── session.md                          menschenlesbare Timeline (Derivat)
    ├── events.jsonl                        maschinenlesbare Wahrheit (append-only)
    ├── hash-chain.jsonl                    Hash-Kette (tamper-evident)
    ├── manifest.json                       sekundäre Nachweise + Datei-Hashes
    ├── policy-decisions.jsonl              Policy-Entscheidungen
    ├── redactions.jsonl                    Redaktionsprotokoll (nie das Secret)
    ├── evidence/{diffs,snapshots,command-output,redaction-reports}/
    └── export/                             Audit-Packs
```

Ordner und Dateien sind nur für den Benutzer lesbar, der sie angelegt hat (`0700` und
`0600`). Ablagen früherer Versionen schließt AuditWall beim nächsten Ereignis. Unter
Windows gelten die Berechtigungen des Benutzerprofils. `auditwall doctor` meldet
Ordner, die sich nicht schließen lassen.

## 9. Bekannte Grenzen

AuditWall macht Änderungen an Akten **erkennbar** (tamper-evident), verhindern kann es
sie nicht: Wer den Rechner verwaltet, kann Programm, Akten und Schlüssel verändern und
die Hooks abschalten. Nicht jede Wirkung eines Befehls ist über Hooks sichtbar, und die
Prüfung von Shell-Befehlen erkennt nicht jede Umgehung. Mehr dazu in
[`THREAT-MODEL.md`](./THREAT-MODEL.md), [`POLICY.md`](./POLICY.md) und
[`KI-TRANSPARENZ.md`](./KI-TRANSPARENZ.md).

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
