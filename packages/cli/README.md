# auditwall: die Kommandozeile von AuditWall

Kostenloser, lokaler Rekorder für KI-Coding-Agenten. Die CLI arbeitet offline: **kein
Netzwerk, kein offener Port, keine Telemetrie.** Alle Daten liegen als Dateien im
Audit-Ordner, eine Datenbank ist nicht nötig. Der Ordner ist `~/AuditWall`, einen anderen
legst du mit der Umgebungsvariable `AUDITWALL_HOME` fest.

AuditWall zeigt, was ein Agent über seine Hooks meldet. Die Aufzeichnung ist
**tamper-evident** (Änderungen werden erkennbar), nicht tamper-proof.

## Befehle

### `auditwall install claude|codex|gemini [--user|--project] [--command <cmd>]`

Trägt die AuditWall-Command-Hooks in die Einstellungen des Agenten ein:

- `--user` (Standard) gilt für alle Projekte, bei Claude Code
  `~/.claude/settings.json`,
- `--project` gilt nur für das aktuelle Arbeitsverzeichnis,
- `--command` ersetzt das Hook-Kommando `auditwall hook`. Es muss `auditwall hook`
  oder ein Skript `auditwall-hook` starten.

Die Hooks brauchen den Befehl `auditwall` im Suchpfad. Fehlt er, sagt `install` das und
endet mit Exit-Code `1`; eingerichtet wird er im Ordner von AuditWall mit
`npm install -g ./packages/cli`.

Bestehende Settings und **fremde Hooks bleiben erhalten** (Merge statt
Überschreiben). Vor jeder Änderung wird ein **Backup** angelegt (Pfad wird
ausgegeben). Erneutes Installieren dupliziert nichts. Ausgegeben werden Scope,
Settings-Pfad und der **Hook-Config-Hash**.

### `auditwall uninstall claude|codex|gemini [--user|--project]`

Entfernt **ausschließlich** die AuditWall-Hooks und räumt leer gewordene
Strukturen ab. Fremde Hooks und übrige Einstellungen bleiben unangetastet. Vor der
Änderung entsteht ein Backup.

### `auditwall hook`

Verarbeitet **ein** Claude-Code-Hook-JSON von stdin (Command-Hook). Wird
normalerweise nicht manuell aufgerufen, sondern von Claude Code über die
installierten Hooks:

1. normalisieren (Claude-Event → Event-Schema 0.1.0),
2. bei `PreToolUse` die Policy Engine auswerten: `block` → `deny`, `ask` →
   `ask` (Entscheidungsausgabe auf stdout im aktuellen
   `hookSpecificOutput`-Format),
3. **immer** protokollieren über dieselbe Ingest-Pipeline wie `ingest`
   (Redaction, Hash-Kette), inklusive `policy.decision`-Event
   und Zeile in `policy-decisions.jsonl`,
4. vor und nach `Write`/`Edit`/`Bash` … den Stand des Git-Projekts vergleichen und
   die **Git-Evidenz** erfassen: `git.files` nennt die Dateien, die während der Aktion
   neu, geändert oder gelöscht wurden, `evidence/diffs/<event_id>.diff` zeigt die
   Stellen (redigiert), dazu `git.head_before/after/branch/repo_root`. Die ersten
   Zeilen des Diffs sagen, was er zeigt und was nicht. Fehlt der Stand vor der Aktion,
   vergleicht der Hook mit dem letzten Commit (`git.compared_to: "last-commit"`).
   Kein Git-Repo → leere Felder, kein Fehler.

**Fail-open:** `stdout` dient ausschließlich der Entscheidung an Claude. Scheitert die
Protokollierung, steht der Fehler auf `stderr`, der Prozess endet mit Exit `0`, und der
Agent läuft weiter. Eingegriffen wird nur bei `deny` und `ask`.

**Dauer:** Jeder Aufruf startet einen Node-Prozess. Das kostet je nach Rechner und Last
etwa 150 bis 500 ms. In Git-Projekten kommen ein Git-Aufruf vor und bis zu drei nach jeder
Aktion dazu, die Dateien ändern oder Befehle ausführen kann. Der Aufwand wächst nicht mit
der Länge der Akte.

Abgedeckte Claude-Events → normalisierte Typen (siehe
[`docs/CLAUDE-ADAPTER.md`](../../docs/CLAUDE-ADAPTER.md)): `SessionStart`,
`UserPromptSubmit`, `PreToolUse`, `PermissionRequest`, `PostToolUse`,
`PostToolUseFailure`, `MessageDisplay`, `SubagentStart/Stop`,
`TaskCreated/Completed`, `Stop`, `SessionEnd`. Nur `SessionEnd` finalisiert die
Session; nicht abgebildete Events werden übergangen.

### `auditwall ingest [--workspace <name>] [--session <id>]`

Liest **ein** Event-JSON von stdin und verarbeitet es lokal:

1. validieren (Event-Schema 0.1.0),
2. Inhalte gemäß Redaktionsmodus redigieren (Default: Modus 2: Rohwerte
   werden nie im Klartext gespeichert),
3. deterministische, belegbasierte Erklärung erzeugen,
4. append-only an `events.jsonl` + `hash-chain.jsonl` anhängen (Hash-Kette),
5. Secret-Funde in `redactions.jsonl` protokollieren (inkl.
   `redaction.applied`-Event und Redaktionsbericht, nie das Secret selbst),
6. bei `session.end` die Session finalisieren (`session.md` erzeugen, Manifest mit
   SHA-256-Datei-Hashes).

Eine Session wird automatisch geöffnet bei `event_type: "session.start"` oder
wenn im Workspace noch keine offene Session existiert. Jeder Aufruf kann ein
eigener Prozess sein (Hook-Modell), die Hash-Kette wird lückenlos fortgesetzt.

**Nachzügler-Schutz:** Trifft ein Event mit der Session-ID einer bereits
**finalisierten** Session ein, wird es mit deutschem Fehler abgelehnt
(Exit-Code `2`). Eine zweite Session mit derselben ID wird nicht angelegt. Eine finalisierte Session ist durch ihr `session.end`
abgeschlossen; weitere Events erfordern eine neue Session (`session.start`
mit neuer Session-ID).

`risk.signals` aus dem Roh-Event durchlaufen vor der Speicherung immer den
Standard-Secret-Scan (Funde landen in `redactions.jsonl`).

```bash
echo '{"event_type":"session.start","agent":{"name":"claude-code"}}' | auditwall ingest
echo '{"event_type":"prompt.user","prompt":"Bitte Tests fixen"}' | auditwall ingest
echo '{"event_type":"session.end"}' | auditwall ingest
```

Rohformat (Auszug): `{event_type, agent?, session_id?, turn_id?,
transcript_path?, cwd?, observed_at?, duration_ms?, tool?{name,input,response},
prompt?, message?, git?, risk?}`: unbekannte Zusatzfelder werden ignoriert.

Redaktionsmodus 3 (Vollbeleg) legt Rohdaten **ausschließlich verschlüsselt**
(AES-256-GCM) unter `evidence/snapshots/raw-vault/` ab und benötigt dafür die
Umgebungsvariable `AUDITWALL_PASSPHRASE`.

### `auditwall sessions [--workspace <name>]`

Listet alle lokalen Sessions: Datum, Workspace, Agent, Session-ID, Eventzahl,
Kurzstatus der Hash-Kette (gültig/ungültig) und Sessionstatus
(offen/abgeschlossen). Lange Session-IDs sind gekürzt; den übrigen Befehlen genügt
ein eindeutiger Anfang ab vier Zeichen.

### `auditwall report <sessionOrdnerOderId>`

Erzeugt `session.md` neu aus `events.jsonl` und `manifest.json` und druckt eine
Kurzzusammenfassung: Events, Risiken, Redaktionen, Hash-Ketten-Status. Bei einer
laufenden Sitzung ist das ein Zwischenstand, den die Datei auch so nennt.

Bei einer abgeschlossenen Akte steht der Hash von `session.md` im Manifest. Hat eine
andere Version die Datei geschrieben, bleibt sie unverändert. Beweiskraft haben
`events.jsonl`, `hash-chain.jsonl` und `manifest.json`.

### `auditwall verify <sessionOrdnerOderId>`

Vollständige Integritätsprüfung:

- rechnet die komplette Hash-Kette nach (jedes Event, Genesis-Regel),
- gleicht `events.jsonl` mit `hash-chain.jsonl` ab,
- rechnet die im Manifest hinterlegten Datei-Hashes nach (bei finalisierten
  Sessions).

Bei einem Bruch wird die **erste Bruchstelle** genannt (Index, Event-ID,
Grund). Exit-Code `1` bei ungültiger Session.

### `auditwall selftest [--session <sessionOrdnerOderId>]`

Netzwerk-Selbsttest: läuft offline und prüft, ob AuditWall selbst Verbindungen nutzt:

- **(a) Statischer Selbst-Scan** des installierten Codes auf Netzwerk-APIs
  (`node:http/https/http2/net/tls/dgram`, `fetch(`, `XMLHttpRequest`,
  `WebSocket`), in der ausgelieferten App im gebündelten Code samt Hook. Jeder
  Treffer ist ein Fehler. Ausgenommen sind im Quellbaum die Selbsttest-Datei
  (sie enthält die Suchmuster) und Testdateien.
- **(b) Laufzeit-Socket-Prüfung** des eigenen Prozesses: macOS über
  `lsof -a -p <pid> -i` (feste Argumente, keine Shell), Linux über
  `/proc/<pid>/fd` gegen `/proc/net/{tcp,tcp6,udp,udp6}`, Windows:
  dokumentierter manueller Prüfweg (Ressourcenmonitor).
- **(c) Manuelle Prüfwege**: OS-Verbindungsmonitor und Offline-Test (Netzwerk
  deaktivieren: alle Funktionen laufen unverändert weiter).

„Bestanden“ (Exit 0) heißt: (a) und (b) sind gelaufen und ohne Befund. Konnte eine
der beiden nicht alles prüfen, lautet das Ergebnis „unvollständig“ (Exit 1), unter
Windows wegen (b) also immer.

Mit `--session` wird das Ergebnis als Event an eine **offene** Session
angehängt und in `manifest.network_selftest` gespeichert.

Der Selbsttest prüft nur AuditWall. Die aufgezeichneten Agenten (z. B. Claude Code)
verbinden sich weiterhin mit ihrem Anbieter.

### `auditwall doctor`

Diagnose: Node-Version (erforderlich ≥ 24), Audit-Root beschreibbar, `config.json`
und `policy.json` gültig (`config.json` wird bei Bedarf mit Standardwerten angelegt),
Ed25519-Schlüsselpaar vorhanden (`private-key.pem` mit Dateirechten 0600),
**Public-Key-Fingerprint** (SHA-256, zum Abgleich signierter Pakete über einen zweiten
Kanal), **Hook-Status** je Agent und Scope (eingetragen? Anzahl Ereignisse,
Hook-Config-Hash), Version.
Abgeschaltete Hooks und Hooks, deren Programm oder Skript fehlt, sind Fehler (Exit-Code 1).

### `auditwall help [befehl]` · `--help` · `--version`

Deutsche Hilfe zur CLI bzw. zu einem einzelnen Befehl.

## Exit-Codes

| Code | Bedeutung                                                                                          |
| ---- | -------------------------------------------------------------------------------------------------- |
| 0    | Erfolg                                                                                             |
| 1    | Prüfung fehlgeschlagen (Hash-Kette/Manifest ungültig, Selbsttest), Selbsttest auch „unvollständig“ |
| 2    | Bedienungs-, Eingabe- oder Konfigurationsfehler                                                    |

## Datenablage

```text
~/AuditWall/                               (bzw. $AUDITWALL_HOME)
├── .auditwall/                             globale Konfiguration
│   ├── config.json                         Redaktionsmodus (Default 2), Workspace
│   ├── policy.json                         eigene Regeln
│   ├── public-key.pem                      Ed25519 (Fingerprint: auditwall doctor)
│   └── private-key.pem                     0600, verlässt nie den Rechner
└── <workspace>/sessions/<YYYY-MM-DD>/<timestamp>-<agent>-<id>/
    ├── session.md                          menschenlesbare Timeline (Derivat)
    ├── events.jsonl                        Ereignisse, eines je Zeile (append-only)
    ├── hash-chain.jsonl                    Hash-Kette (tamper-evident)
    ├── manifest.json                       Angaben zur Session + Datei-Hashes
    ├── policy-decisions.jsonl              Entscheidungen der Regeln
    ├── redactions.jsonl                    Redaktionsprotokoll (nie das Secret)
    ├── evidence/{diffs,snapshots,command-output,redaction-reports}/
    └── export/                             Audit-Packs
```

## Lizenz

Code: Apache-2.0, siehe [`LICENSE`](../../LICENSE).

Fragen oder etwas fehlt? info@der-ki-auditor.de
