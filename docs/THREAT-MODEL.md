# Bedrohungsmodell (Threat Model)

Dieses Dokument beschreibt, **wogegen** AuditWall schützt und **wogegen nicht**.
AuditWall ist **tamper-evident, nicht tamper-proof**: Nachträgliche Änderungen werden
_erkennbar_, technisch _unmöglich_ sind sie nicht.

## 1. Zweck und Geltungsbereich

AuditWall ist ein **lokaler Rekorder** für KI-Coding-Agenten
(Claude Code, Codex, Gemini CLI und Aider). Es zeichnet die _beobachtbaren_ Handlungen eines
Agenten auf (Prompts, Tool-Aufrufe, Shell-Befehle, Datei- und Git-Diffs,
Freigaben, Blockaden, Fehler, Ergebnisse) und legt sie als **Akte** ab (Append-only-Eventlog, Hash-Kette, Manifest, optional
Ed25519-signiertes Audit-Pack).

Geltungsbereich dieses Modells:

- die CLI `auditwall` und ihre Kernpakete (`audit-store`, `policy-engine`,
  `redactor`, `export-pack` …),
- die gehärtete Electron-Desktop-App (`src/main`, `src/preload`,
  `src/renderer`),
- der lokale Audit-Ordner (`~/AuditWall`, überschreibbar via
  `AUDITWALL_HOME`).

Nicht im Geltungsbereich: die Infrastruktur des Agenten selbst (Modell,
Provider-API, dessen Netzwerkverkehr) sowie das darunterliegende Betriebssystem.

## 2. Vertrauens- und Angreifermodell

### 2.1 Vertrauensanker

- **Der Nutzer und seine Maschine gelten als vertrauenswürdig**, solange kein
  fremder Angreifer lokale Admin-/Root-Rechte besitzt. Gegen die Person, der die
  Maschine gehört, schützt AuditWall nicht.
- **Vertrauensanker der Akten ist der öffentliche Ed25519-Schlüssel**
  bzw. dessen Fingerprint. Ein Empfänger eines Audit-Packs prüft die Signatur
  gegen einen unabhängig übermittelten Fingerprint (siehe
  [`HASH-KETTE.md`](./HASH-KETTE.md)).
- **Vertrauensanker der Software ist der öffentliche Quellcode.** Wer einem
  fertigen Paket nicht traut, baut selbst (siehe [`REPRODUZIERBARKEIT.md`](./REPRODUZIERBARKEIT.md)).

### 2.2 Betrachtete Angreifer

| Angreifer                                     | Fähigkeiten (Annahme)                                                        | Im Schutzumfang?                                                              |
| --------------------------------------------- | ---------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| **Der überwachte Agent**                      | ruft Tools/Shell auf, schreibt Dateien, kann versuchen, unbemerkt zu handeln | **Ja:** sein beobachtbares Verhalten wird erfasst und tamper-evident abgelegt |
| **Nachträglicher Manipulator** (Nutzerrechte) | will die fertige Akte fälschen, kürzen, umschreiben                          | **Ja:** Manipulation wird durch Hash-Kette/Signatur _erkennbar_               |
| **Neugieriger Netzwerkbeobachter**            | belauscht das lokale Netz                                                    | **Ja:** AuditWall sendet nichts                                               |
| **Lokaler Administrator / Root**              | voller Zugriff auf Programm, Logs, Zeit, Schlüssel, Speicher                 | **Nein:** siehe Abschnitt 4.1                                                 |
| **Angreifer der Agent-Cloud**                 | kontrolliert die Modell-/Provider-Verbindung des Agenten                     | **Nein:** siehe Abschnitt 4.2                                                 |

### 2.3 Grundannahmen

- Das Betriebssystem und seine Kryptografie-Primitive (`node:crypto`) sind
  intakt und nicht kompromittiert.
- Akten und privater Signaturschlüssel sind nur für den Benutzer lesbar, der sie
  angelegt hat (Ordner 0700, Dateien 0600). Programme desselben Benutzers, auch der
  überwachte Agent, könnten beides lesen; davor steht nur der Policy-Wächter
  (Abschnitt 3.2).
- Du sicherst deine Akten selbst (z. B. per Backup). AuditWall ist kein
  unveränderlicher Speicher.

## 3. Was AuditWall schützt

### 3.1 Akte mit Hash-Kette

- **Append-only-Eventlog** (`events.jsonl`) mit **fortlaufender Hash-Kette**
  (`hash-chain.jsonl`): Jedes Event bindet den Hash des Vorgängers ein und ist
  an die Session-ID gebunden. Kürzen (Truncation), Herabstufen (Downgrade),
  Umschreiben oder das Vertauschen von Events zwischen Sessions macht
  `auditwall verify` **sichtbar**, bei offenen Sessions mit Einschränkung
  ([`HASH-KETTE.md`](./HASH-KETTE.md), Abschnitt 5).
- **Manifest** (`manifest.json`) mit Datei-Hashes aller Belege, inklusive des
  `evidence/`-Baums und dem **`sbom_hash`** der Software.
- **Signiertes Audit-Pack** (Ed25519 über kanonische Bytes): `verify --pack`
  läuft auf jedem Rechner mit installiertem AuditWall, braucht nur das Pack und lehnt jeden **nicht vom Manifest
  verankerten** Pack-Eintrag ab (unverankert ⇒ UNGÜLTIG).

### 3.2 Policy-Wächter

- Die Policy-Engine prüft jeden `PreToolUse`-Aufruf. Bekannte Gefahren
  (`rm -rf /`, `mkfs`, `dd` auf Geräte, Schreiben außerhalb des Workspace …)
  werden **geblockt** (`deny`), riskante Aktionen (`git push`, Netzwerk-,
  Secret-Datei-Zugriffe) lösen eine **Rückfrage** (`ask`) aus.
- Der Agent soll seine eigene Aufzeichnung nicht unbemerkt ändern: Schreiben und
  Löschen in den Akten und das Lesen des Signaturschlüssels werden geblockt,
  Eingriffe in die Hook-Einstellungen lösen eine Rückfrage aus. Schaltet eine
  Änderung die Hooks in einer laufenden Sitzung ab, steht das als letzter Eintrag
  in der Akte. Das ist eine Prüfung der erkennbaren Pfade, keine Zugriffssperre:
  Der Agent hat dieselben Rechte wie der Nutzer (siehe `POLICY.md`, Abschnitt 5).
- Stürzt die Auswertung ab, fragt der Hook nach, bei Codex sperrt er. Bei Aider gibt es
  keinen Wächter. Details und Grenzen: [`POLICY.md`](./POLICY.md).

### 3.3 Kein Port, kein Netz

- Der **Produktcode enthält keinen Netzwerk-, Port- oder Telemetriecode.** Geprüft
  wird das durch:
  - **Netzwerk-Isolationstest** (`scripts/network-isolation-test.mjs` +
    `tests/unit/network-isolation.test.ts`): Der Ablauf ingest →
    report → verify → export → readiness läuft mit **ersetzten**
    Netz-Modulen (`net`, `tls`, `http`, `https`, `dgram`, `dns`, `dns.promises`,
    `fetch`). Jeder Verbindungsversuch lässt den Test mit Aufrufstelle scheitern.
    Der Test läuft ohne Netz.
  - **Test der laufenden App** (`scripts/app-runtime-noport.mjs`): startet
    die Electron-App und prüft mit Bordmitteln, dass der
    Prozessbaum **keinen Inet-Socket** öffnet (erkennt auch gebundene
    UDP-Ports).
  - **Guard** (`scripts/assert-no-paid-gates.mjs`): sucht in der CI nach Telemetrie,
    Lizenzabfragen und Bezahlschranken.

### 3.4 Redaktion vertraulicher Inhalte

Die Redaktion (Voreinstellung: Modus 2) ersetzt erkannte Secrets (API-Keys,
private Schlüssel, Passwörter) vor dem Speichern. Details und Lücken:
[`REDAKTION.md`](./REDAKTION.md).

## 4. Wogegen AuditWall nicht schützt

Was eine Akte belegt und was nicht, vertieft [`BEWEISGRENZEN.md`](./BEWEISGRENZEN.md).

### 4.1 Kein Schutz gegen den lokalen Administrator/Root

Wer volle Admin-/Root-Rechte auf **derselben** Maschine besitzt, kann Programm,
Logs, Systemzeit, den privaten Schlüssel und beliebige Dateien verändern,
inklusive der Möglichkeit, eine Akte konsistent **neu zu signieren**. Das kann ein
lokales Werkzeug nicht verhindern.

**Was hilft:** Audit-Packs zeitnah exportieren und an einem anderen Ort ablegen. Den
Fingerprint des öffentlichen Schlüssels vorab über einen zweiten Kanal weitergeben. Dann
fällt ein neuer Schlüssel auf. Wer den alten Schlüssel hat, kann damit aber auch neue
Akten signieren. Externe Zeitstempel und Schlüssel auf eigener Hardware bringt AuditWall
nicht mit.

### 4.2 Der überwachte Agent kann eigene Cloud-Verbindungen aufbauen

AuditWall sendet keine Daten. Der **Agent** spricht mit seinem Anbieter, und AuditWall
**unterbindet** das **nicht**. Es ist weder Firewall noch Proxy.

**Was AuditWall leistet:** Netzwerkbezogene Tool-Aufrufe des Agenten stehen in der Akte,
bei Netzwerkbefehlen in der Shell fragt der Wächter nach.

### 4.3 Nicht jeder OS-Side-Effect wird über Hooks erfasst

Startet der Agent einen Shell-Befehl, der intern viele Dateien schreibt, sieht
der Hook zunächst nur **den Befehl**. Einzelne interne Dateiänderungen werden
nur **indirekt** erfasst: durch den Vergleich des Git-Projekts vor und nach der
Aktion.

**Was AuditWall leistet:** Es nennt die Dateien, die sich während der
Aktion geändert haben, und zeigt den Diff. Das gilt für Dateien, die Git sieht. Der
Beleg sagt nicht, wer sie geändert hat: Gleichzeitige Änderungen von Hand oder durch
andere Programme stehen mit darin. Eine Erfassung auf Ebene des Betriebssystems gibt es nicht.

### 4.4 Die Prüfung von Shell-Befehlen ist nicht lückenlos

Die Prüfung erkennt bekannte Gefahren auch hinter Hüllbefehlen (`sudo`, `env`,
`timeout`, `xargs` …), Klammerausdrücken, Anführungszeichen und `cd`. Ein **unbekannter
Hüllbefehl** (`foobar rm -rf /`), ein Skript oder ein zur Laufzeit gebauter Befehl
kommt durch (siehe [`POLICY.md`](./POLICY.md), Abschnitt 5). Eine Sandbox ist AuditWall
nicht.

**Was AuditWall leistet:** Der Aufruf steht trotzdem in der Akte.

### 4.5 Die Aufzeichnung lässt sich abschalten

Wer die Einstellungen des Agenten ändern darf, kann die Hooks entfernen oder den Agenten
ohne sie starten. Dann entsteht kein Eintrag. Versucht der Agent selbst, seine
Hook-Einstellungen zu ändern, fragt der Wächter nach. Gegen die Person am Rechner hilft
das nicht.

### 4.6 Keine Gedanken der KI

AuditWall zeigt **nicht** die internen Gedanken des Modells, nur Eingaben,
Tool-Aufrufe, betroffene Dateien und Befehle und Ergebnisse.

## 5. Restrisiken und Gegenmaßnahmen (Übersicht)

| Restrisiko                                   | Gegenmaßnahme im Produkt                                                    | Verbleibende Grenze                                                        |
| -------------------------------------------- | --------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Lokaler Admin fälscht + re-signiert die Akte | Audit-Pack und Fingerprint früh an anderer Stelle hinterlegen               | auf der Maschine selbst nicht abwendbar (4.1)                              |
| Agent sendet selbst Daten in die Cloud       | `ask` bei Netzwerkbefehlen                                                  | AuditWall unterbindet es nicht (4.2)                                       |
| Interne Datei-Effekte eines Shell-Befehls    | Vergleich des Git-Projekts vor und nach der Aktion                          | keine lückenlose Erfassung (4.3)                                           |
| Unbekannter Hüllbefehl umgeht die Sperre     | Aufruf steht in der Akte                                                    | Prüfung nicht vollständig (4.4)                                            |
| Hooks werden entfernt                        | Rückfrage, wenn der Agent es versucht                                       | mit genügend Rechten nicht abwendbar (4.5)                                 |
| Kompromittierte Abhängigkeit                 | wenige Pakete, Lockfile, `npm audit` in CI, SBOM, keine Postinstall-Skripte | siehe [`ABHAENGIGKEITEN-UND-UPDATES.md`](./ABHAENGIGKEITEN-UND-UPDATES.md) |
| Manipuliertes fertiges Paket                 | selbst bauen, Hashes vergleichen                                            | siehe [`REPRODUZIERBARKEIT.md`](./REPRODUZIERBARKEIT.md)                   |

## 6. Electron-Härtung

Einstellungen der Desktop-App. Fundstellen: `src/main/main.ts` und
`src/main/security.ts`.

| Härtungspunkt                | Zustand | Nachweis / Fundstelle                                                                              |
| ---------------------------- | ------- | -------------------------------------------------------------------------------------------------- |
| `contextIsolation`           | ✅ an   | `webPreferences.contextIsolation: true` (`main.ts`)                                                |
| `nodeIntegration`            | ✅ aus  | `nodeIntegration: false` (+ `…InWorker`/`…InSubFrames: false`)                                     |
| `sandbox`                    | ✅ an   | `sandbox: true`; Preload als gesandboxte `preload.cjs`                                             |
| `webSecurity`                | ✅ an   | `webSecurity: true`, `allowRunningInsecureContent: false`                                          |
| `webviewTag`                 | ✅ aus  | `webviewTag: false` **und** `will-attach-webview` → `preventDefault()`                             |
| `experimentalFeatures`       | ✅ aus  | `experimentalFeatures: false`                                                                      |
| Navigation-Lockdown          | ✅      | `will-navigate` + `will-redirect` → nur `app://`-Ursprung erlaubt (`istErlaubteNavigation`)        |
| Fenster-/Popup-Kontrolle     | ✅      | `setWindowOpenHandler(() => ({ action: 'deny' }))`: kein `shell.openExternal`-Pfad im Code         |
| Berechtigungen               | ✅      | `setPermissionRequestHandler(… cb(false))`: jede Anfrage (Kamera/Standort/…) abgelehnt             |
| Nur-lokales Protokoll        | ✅      | eigenes `app://`-Schema (standard+secure), Pfad-contained, `..`-Ausbruch → 403 (`planeAppAnfrage`) |
| Kein HTTP-Server/Port        | ✅      | keine `listen`/Server-API; belegt durch `app-runtime-noport.mjs`                                   |
| Kein Auto-Updater/Telemetrie | ✅      | kein `autoUpdater`, kein `crashReporter`-Upload (siehe `ABHAENGIGKEITEN-UND-UPDATES.md`)           |
| Content-Security-Policy      | ✅      | strikt, siehe Abschnitt 7                                                                          |

## 7. Content-Security-Policy (CSP)

Die CSP ist in `src/main/security.ts` (`CSP_DIRECTIVES`) definiert und wird
**doppelt** durchgesetzt: als Response-Header des `app://`-Protokolls **und**
über `onHeadersReceived` der Standard-Session (Defense-in-depth).

```
default-src 'self'; base-uri 'none'; object-src 'none'; script-src 'self';
style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none';
frame-src 'none'; child-src 'none'; worker-src 'none'; manifest-src 'self';
form-action 'none'; frame-ancestors 'none'
```

Die CSP enthält **keine** `unsafe-inline`- und **keine** `unsafe-eval`-Ausnahme.

Die wichtigsten Direktiven:

- **`default-src 'self'`** bindet alles an das lokale `app://`-Protokoll; es
  gibt keine Remote-Quelle.
- **`connect-src 'none'`** verbietet `fetch`/XHR/WebSocket vollständig, der
  Renderer kann keine Verbindung aufbauen.
- **`script-src 'self'` / `style-src 'self'`** erlauben nur externe, gebündelte
  Dateien; **kein Inline-Skript und kein Inline-Style**. Der Renderer nutzt
  daher ausschließlich gebündelte `.js`/`.css`-Assets (kein `unsafe-inline`
  nötig).
- **`object-src 'none'`, `frame-src 'none'`, `frame-ancestors 'none'`,
  `form-action 'none'`, `base-uri 'none'`** schließen Plugins, eingebettete
  Frames, Clickjacking, Formular-Exfiltration und `<base>`-Umleitung aus.

## 8. IPC-Vertrauensgrenze (Fuzzing / Negativtests)

Die IPC-Kanalnamen sind die **einzige** Vertrauensgrenze zwischen dem (potenziell
kompromittierbaren) Renderer und dem Main-Prozess. Jeder Kanal validiert seine
Eingabe mit einem restriktiven Zod-Schema (`.strict()`, Längen-/Zeichen-Grenzen),
bevor der Main-Prozess irgendetwas liest oder schreibt (`src/shared/schemas.ts`,
`src/main/dispatch.ts`).

`src/main/dispatch-fuzz.test.ts` prüft alle **14** Kanäle aus
`REQUEST_SCHEMAS` gegen den echten Dispatcher (`handleIpc`, ohne
Electron) mit bösartigen Eingaben:

- falsche Typen (Zahl/Boolean/Objekt/Array statt String bzw. Objekt),
- fehlende Pflichtfelder, `strict`-verletzende Zusatzfelder,
- überlange Strings (> 1 MB), Null-Byte/Steuerzeichen,
- tief verschachtelte Objekte, riesige Arrays/Objekte,
- für alle ref-/pfad-tragenden Kanäle die volle Traversal-Palette
  (`../`, absolut, führender Slash, Backslash, URL-codiert `%2e%2e`, Unicode).

`handleIpc` **wirft nie** und
liefert ein typisiertes `IpcResult` mit `validation` (Zod), `not_found`
(Pfad-Ausbruch), `confirmation` (unbestätigter Rohdaten-Export) oder
`unknown_channel`. Kein Aufruf liest oder schreibt außerhalb der Audit-Wurzel,
und **keine absoluten Pfade und keine Stacktraces** gelangen an den Renderer
(eigens geprüft). Für die Kanäle zum Einrichten und zur Agentenerkennung gibt es eigene
Schemas und Tests (`setup-dispatch.test.ts`, `agent-dispatch.test.ts`).

## 9. Aufrufe anderer Programme

Der gesamte Produkt-Code (`packages/<name>/src` ohne Tests, `src/main`,
`src/preload`, `src/renderer`, `hooks`) nutzt `child_process` an **vier**
Stellen, alle **ohne Shell** und mit Argument-Array:

| Stelle                                  | Aufruf                                        | Warum sicher                                                                                                                                             |
| --------------------------------------- | --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `packages/cli/src/git-snapshot.ts`      | `execFileSync('git', args)`                   | Nur lesende Git-Kommandos (`rev-parse`/`status`/`diff`/`hash-object` ohne Schreiben); festes Binary, Argument-Array; Pfade nur hinter `--` und wörtlich. |
| `packages/cli/src/commands/selftest.ts` | `spawnSync('lsof', [...])`                    | Laufzeit-Socket-Prüfung des eigenen Prozesses; festes Binary, feste Argumente (`-a -p <pid> -i -n -P`); keine nutzergesteuerte Zeichenkette.             |
| `src/main/node-interpreter.ts`          | `spawnSync(<node>, ['--version'])`            | Fragt ein gefundenes Node nach seiner Version. Der Pfad stammt aus dem Suchpfad oder einer festen Liste üblicher Orte.                                   |
| `src/main/process-scan.ts`              | `spawnSync('pgrep' \| 'ps' \| 'lsof', [...])` | Lesende Erkennung laufender Agenten. Einziges veränderliches Argument ist eine zuvor als Ganzzahl geprüfte Prozess-ID.                                   |

`execFile*`/`spawn*` übergeben Argumente **direkt** an das Programm (kein
Shell-Parsing). Es gibt keine Kommandozeichenkette, in die ein Nutzer- oder
Agentenwert interpoliert werden könnte. Weder `shell: true` noch `exec`/
`execSync` (die ihr Argument über `/bin/sh` ausführen) kommen im Produkt-Code
vor.

`tests/unit/child-process-shell-guard.test.ts`
scannt den Produkt-Code statisch (Teil von `npm run verify`) und schlägt fehl,
sobald

- `exec`/`execSync` aus `child_process` importiert oder aufgerufen wird, auch
  über einen Modul-Binder (`import * as cp` / Default-Import / `require`) als
  `cp.exec(…)`/`cp.execSync(…)` oder inline als
  `require('child_process').exec(…)`,
- eine `shell: true`- oder `shell: '<pfad>'`-Option (auch an `spawn`/`execFile`)
  auftaucht, **oder**
- eine **neue** Datei mit `child_process` außerhalb der vier genannten Stellen
  hinzukommt.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
