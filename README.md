# AuditWall

AuditWall ist ein kostenloser, lokaler Rekorder mit Sicherheits-Gate für
KI-Coding-Agenten. Er zeichnet auf, was Claude Code, Codex, Gemini CLI und Aider über
ihre Aktionen melden, und verkettet die Einträge so, dass spätere Änderungen auffallen.
Bei Claude Code, Codex und Gemini CLI sperrt er gefährliche Aktionen, bevor sie laufen.
Aider bietet dafür keine Schnittstelle.

Alles bleibt auf deinem Rechner: keine Cloud, kein Account, keine Telemetrie. Eine
Datenbank ist nicht nötig, die Akten sind normale Dateien. Den Ablageort bestimmst du über
die Umgebungsvariable `AUDITWALL_HOME`.

Fragen oder etwas fehlt? info@der-ki-auditor.de

## Was AuditWall aufzeichnet

AuditWall führt eine lokale, prüfbare Akte jeder Agenten-Sitzung. Je nach Agent enthält sie:

- Prompts und sichtbare Antworten des Assistenten
- Werkzeug-Aufrufe vor und nach der Ausführung, samt Fehlern
- Shell-Befehle und ob sie gescheitert sind, soweit der Agent es meldet
- Datei-Änderungen und Git-Diffs als Belege
- Aufrufe von MCP-Werkzeugen inklusive Argumenten
- Entscheidungen des Sicherheits-Gates (erlaubt, nachgefragt, blockiert)
- das vom Agenten ausgegebene Reasoning, sofern der Agent es liefert

## Aktives Sicherheits-Gate

Bei Claude Code, Codex und Gemini CLI prüft AuditWall jeden Werkzeugaufruf, den der
Agent meldet, bevor er läuft:

- Es sperrt zerstörerische Befehle wie `rm -rf /`, `mkfs` oder direktes
  Schreiben auf ein Gerät, auch hinter Programmen wie `sudo`, `env` oder
  `timeout`.
- Es fragt vor sensiblen Aktionen nach, etwa bei `git push`, Netzwerkzugriffen
  oder dem Lesen von Secret-Dateien. Codex kennt an dieser Stelle keine Rückfrage;
  dort erscheint eine Warnung.
- Es schützt die eigene Akte: Erkannte Versuche, sie zu ändern, werden gesperrt, und
  Eingriffe in die Hook-Einstellungen lösen eine Rückfrage aus. Werden die Hooks mitten in
  einer Claude-Code-Sitzung abgeschaltet, steht das in der Akte.
- Es arbeitet fail-open: Scheitert die Protokollierung, läuft der Agent weiter.

Die Regeln und wie du eigene ergänzt, stehen in [`docs/POLICY.md`](./docs/POLICY.md).

## Automatische Redaktion von Geheimnissen

API-Schlüssel, Passwörter, private Schlüssel und `.env`-Werte werden erkannt und
unkenntlich gemacht, bevor irgendetwas gespeichert wird, auch kurze Passwörter in
Befehlen wie `mysql -p…`. Verweise wie `$DB_PASSWORD` bleiben lesbar. Kein Scanner
findet jedes Geheimnis; die Grenzen stehen in [`docs/REDAKTION.md`](./docs/REDAKTION.md).

## Änderungen an der Akte fallen auf

Jede Sitzung liegt als Datei mit fortlaufender Hash-Kette vor. Wer einen Eintrag ändert,
entfernt oder verschiebt, unterbricht die Kette, und das zeigt sich beim Nachrechnen. Das
exportierte Audit-Paket ist zusätzlich mit deinem Schlüssel signiert (Ed25519).

- `auditwall verify <sitzung>` rechnet die Hash-Kette nach.
- `auditwall export <sitzung>` erzeugt ein signiertes Audit-Paket als ZIP.
- `auditwall verify --pack <paket.zip>` prüft ein Paket auf einem anderen
  Rechner, ohne Netz.

## Unterstützte Agenten

| Agent       | Anbindung                                                      | Sperren | Rückfragen       |
| ----------- | -------------------------------------------------------------- | ------- | ---------------- |
| Claude Code | `auditwall install claude`                                     | ja      | ja               |
| Codex       | `auditwall install codex`, danach dort mit `/hooks` vertrauen  | ja      | nur Warnung      |
| Gemini CLI  | `auditwall install gemini`                                     | ja      | ja, ab März 2026 |
| Aider       | `auditwall install aider` und `auditwall import-aider <datei>` | nein    | nein             |

Mit echten Sitzungen geprüft sind Claude Code und Codex (Codex CLI 0.180.0). Gemini CLI
und Aider sind nach deren Dokumentation angebunden und bisher nur in automatischen Tests
gelaufen.

Was jeder Agent meldet und was nicht, steht in
[Adapter-Abdeckung](docs/ADAPTER-ABDECKUNG.md).

## Desktop-App mit Live-Monitor

Die Desktop-App AuditWall zeigt laufende Claude-Code-Sitzungen live an. Ein Popup
fragt bei einer neuen Sitzung, ob sie aufgezeichnet werden soll. Pro Projekt lässt
sich die Aufzeichnung ein- und ausschalten, und der Log-Ordner öffnet sich am Ende
einer Sitzung automatisch. Ein Einrichtungs-Assistent führt ohne Terminal durch
die erste Konfiguration. Die App öffnet keinen Port. Sie läuft unter macOS auf Apple
Silicon und braucht ein installiertes Node.js ab Version 24, weil die Hooks damit laufen.
Für Windows liegt ein Bauskript bei; auf Windows erprobt ist die App noch nicht.

## Auswertung und Export

- Ein Management-Report als deutsches PDF fasst eine Sitzung in einfacher Sprache
  zusammen.
- Ein Export im Elastic-ECS-Format lässt sich in SIEM-Systeme wie Graylog oder Elastic
  laden.
- Ein Audit-Readiness-Report fasst Aktionen, Sperren und Redaktionen zusammen und nennt
  die Grenzen der Aufzeichnung.

## Team-Übersicht ohne Server

Mehrere Personen legen ihre signierten Audit-Pakete in einen gemeinsamen Ordner:

- `auditwall push <ordner>` legt das signierte Paket einer Sitzung ab.
- `auditwall team <ordner>` prüft jedes Paket einzeln und fasst alle zu einer
  Übersicht je Maschine und Projekt zusammen, optional als HTML- oder PDF-Report.

Dafür genügt ein gemeinsamer Ordner, ein Server ist nicht nötig.

## Reasoning

Gibt ein Agent sein Reasoning aus, steht es als eigener, redigierter Eintrag in der Akte.
Es ist eine Ausgabe des Modells und belegt nicht, warum das Modell etwas getan hat.

## Bekannte Grenzen

- **Nur was der Agent meldet.** AuditWall sieht, was über die Hooks ankommt. Was ein
  gestartetes Programm oder Skript danach selbst tut, steht nicht einzeln in der Akte.
- **Aider wird nur aufgezeichnet**, und zwar nachträglich und ohne Prompts, Befehle und
  Dateiinhalte. Gesperrt wird dort nichts. Codex kennt vor einer Aktion keine Rückfrage,
  dort bleibt es bei einer Warnung.
- **Hooks lassen sich abschalten.** Wer genügend Rechte auf dem Rechner hat, kann sie
  entfernen oder die Akten löschen. Geschieht das in einer laufenden Claude-Code-Sitzung
  über die Einstellungen, steht es in der Akte. Sonst fehlt die Aufzeichnung einfach.
- **Wer den privaten Schlüssel hat, kann eine Akte neu berechnen und signieren.** Gleich
  den Fingerprint deshalb über einen zweiten Weg ab.
- **Die Regeln erkennen bekannte Muster.** Ein Skript, ein unbekanntes Programm oder ein
  zusammengesetzter Befehl kann ihnen entgehen. Einige Cloud-Befehle, zum Beispiel
  `terraform destroy`, `kubectl delete` und `aws s3 rm --recursive`, laufen ohne
  Rückfrage, bis du sie in `policy.json` ergänzt ([Beispiel](./docs/POLICY.md)).
- **AuditWall ersetzt keine Sandbox.** Bei einem Fehler im Hook läuft der Agent weiter.
- **Die Redaktion findet nicht jedes Geheimnis.** Behandle die Akten vertraulich.
- **Jede Aktion dauert etwas länger**, weil der Hook einen Node-Prozess startet: je nach
  Rechner und Last etwa 150 bis 500 ms.
- **Die App ist nicht mit einem Herausgeberzertifikat signiert.** Das Betriebssystem warnt
  deshalb beim ersten Start einer heruntergeladenen Fassung.
- **Unter Windows** prüft der Netzwerk-Selbsttest keine Verbindungen und meldet deshalb
  immer „unvollständig“.

Mehr dazu: [Beweisgrenzen](./docs/BEWEISGRENZEN.md),
[Bedrohungsmodell](./docs/THREAT-MODEL.md), [Adapter-Abdeckung](./docs/ADAPTER-ABDECKUNG.md).

## Datenschutz und Betriebsrat

In den Akten stehen Prompts, Zeiten und Projekte, also auch Daten über die Menschen, die
mit dem Agenten arbeiten. Willst du AuditWall auf Rechnern von Beschäftigten einsetzen,
klär das vorher: Zweck, Zugriff, Löschfristen, Information der Beschäftigten und die
Beteiligung des Betriebsrats. Was dabei hilft, steht in
[`docs/DATENSCHUTZ.md`](./docs/DATENSCHUTZ.md). Das ist keine Rechtsberatung.

## Kostenlos und quelloffen

AuditWall ist dauerhaft kostenlos für alle, auch für Unternehmen und Behörden. Es
gibt keine Lizenzschlüssel, keine Nutzerkonten, keine Nutzungslimits und keine
Bezahlschranken. Der Code steht unter Apache 2.0, die Dokumentation unter
CC BY 4.0.

## Schnellstart

Du brauchst Node.js ab Version 24 und einen Agenten, zum Beispiel Claude Code. Nur
`git clone` und `npm ci` brauchen Netz.

**1. Einrichten**

```bash
git clone https://github.com/LZimmermann89/AuditWall.git
cd AuditWall
npm ci
npm run build
npm install -g ./packages/cli       # stellt den Befehl »auditwall« bereit
```

Der letzte Schritt ist nötig: Die Hooks rufen `auditwall` auf. Der Befehl zeigt auf
diesen Ordner, er muss also liegen bleiben.

**2. Anbinden und aufzeichnen**

```bash
auditwall doctor                    # Diagnose, legt Einstellungen und Schlüssel an
auditwall install claude            # Hooks in ~/.claude/settings.json eintragen
```

Öffne danach ein Projekt mit `claude`, gib dem Agenten eine Aufgabe und beende die
Sitzung mit `/exit`.

**3. Ansehen und prüfen**

```bash
auditwall sessions                  # aufgezeichnete Sitzungen mit ihrer Kennung
auditwall verify <sitzung>          # Hash-Kette einer Sitzung prüfen
auditwall export <sitzung>          # signiertes Audit-Paket erzeugen
```

Steht die Sitzung nicht in der Liste, sagt `auditwall doctor`, woran es liegt.

**Aktualisieren und entfernen**

```bash
git pull && npm ci && npm run build
auditwall install claude            # trägt neue Ereignisse nach

auditwall uninstall claude          # Hooks rückstandsfrei entfernen, die Akten bleiben
npm uninstall -g auditwall
```

**Ablageort wählen**

Ohne weitere Angabe liegen Akten, Einstellungen und Schlüssel unter `~/AuditWall`. Einen
anderen Ordner legst du über `AUDITWALL_HOME` fest, zum Beispiel in `~/.zshrc`:

```bash
export AUDITWALL_HOME="$HOME/Documents/Akten"
```

Die Variable muss überall gelten, wo der Agent, die CLI und die App starten. Vorhandene
Akten ziehen nicht mit um; verschieb den Ordner dafür selbst. Eine aus dem Finder
gestartete App sieht Variablen aus der Shell nicht. `auditwall doctor` zeigt, welcher
Ordner gerade gilt.

## Dokumentation

Ausführliche Anleitungen liegen im Ordner [`docs/`](docs/), unter anderem
[Bedienung](docs/BEDIENUNG.md), [Hash-Kette](docs/HASH-KETTE.md),
[Policy](docs/POLICY.md), [Redaktion](docs/REDAKTION.md) und
[Netzwerk-Selbsttest](docs/NETZWERK-SELBSTTEST.md).
