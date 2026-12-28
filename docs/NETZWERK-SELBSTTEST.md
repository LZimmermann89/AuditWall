# Netzwerk-Selbsttest: prüfen, dass AuditWall nichts sendet

AuditWall **sendet selbst keine Daten und öffnet keinen Port.** Dieses Dokument zeigt,
wie du das nachprüfst: in der App, über die CLI und mit Bordmitteln des
Betriebssystems. Am Ende steht, wie du das Ergebnis ohne Vorwissen abliest.

## Was der Test nicht sagt

Der Selbsttest prüft **AuditWall selbst**. Er sagt **nichts** darüber aus,
ob der aufgezeichnete Agent (Claude Code, Codex, Gemini CLI, Aider) Daten sendet. Diese
Agenten sprechen weiter mit ihrem Anbieter (siehe
[`KI-TRANSPARENZ.md`](./KI-TRANSPARENZ.md), [`THREAT-MODEL.md`](./THREAT-MODEL.md)).

## Prüfweg 1: CLI-Selbsttest (`auditwall selftest`)

```bash
auditwall selftest
```

Der Selbsttest läuft **komplett offline** und besteht aus drei Teilen:

- **(a) Statischer Selbst-Scan** des installierten Codes auf Netzwerk-APIs
  (`node:http/https/http2/net/tls/dgram`, `fetch(`, `XMLHttpRequest`,
  `WebSocket`). Geprüft wird, was dort liegt: in der ausgelieferten App der
  gebündelte Code samt Aufzeichnungs-Hook, im Quellbaum alle Pakete, die App und
  der Hook. Jeder Treffer ist ein Fehler. Ausgenommen sind nur die
  Selbsttest-Datei im Quellbaum (sie enthält die Suchmuster) und
  Testdateien.
- **(b) Laufzeit-Socket-Prüfung** des eigenen Prozesses: auf macOS über
  `lsof -a -p <pid> -i` (feste Argumente, keine Shell), auf Linux über
  `/proc/<pid>/fd` gegen `/proc/net/{tcp,tcp6,udp,udp6}`. Auf Windows nennt die
  Ausgabe stattdessen den manuellen Prüfweg (Ressourcenmonitor).
- **(c) Manuelle Prüfwege:** Hinweise auf den OS-Verbindungsmonitor und den
  Offline-Test (siehe unten).

Das Gesamtergebnis kennt drei Ausgänge:

| Ergebnis       | Bedeutung                                                            | Exit |
| -------------- | -------------------------------------------------------------------- | ---- |
| bestanden      | Scan und Socket-Prüfung sind gelaufen, beide ohne Befund             | 0    |
| fehlgeschlagen | Netzwerk-API im Code oder offener Internet-Socket gefunden           | 1    |
| unvollständig  | kein Befund, aber eine der beiden Prüfungen konnte nicht alles sehen | 1    |

Unter Windows fehlt die automatische Socket-Prüfung. Dort lautet das Ergebnis daher
immer „unvollständig“, und der manuelle Prüfweg gehört dazu.

Mit `--session` hält der Selbsttest das Ergebnis zusätzlich in einer offenen Session
fest:

```bash
auditwall selftest --session <sessionOrdnerOderId>
```

Das Ergebnis wird als Event an die Session angehängt und in
`manifest.network_selftest` gespeichert. Das Event ist Teil der Hash-Kette und des
Audit-Packs.

## Prüfweg 2: Anzeige in der Desktop-App

Die App enthält die Ansicht **Netzwerk-Selbsttest**. Sie zeigt dasselbe Ergebnis
wie die CLI (statischer Scan, Laufzeit-Socket-Prüfung, manuelle Prüfwege) in
Klartext an, grün nur, wenn alles geprüft wurde und nichts gefunden ist, gelb bei
einem unvollständigen Test, rot bei einem Befund. Die Ansicht nennt außerdem die manuellen
Prüfwege, damit du das Ergebnis unabhängig gegenprüfen kannst.

## Prüfweg 3: laufende App ohne Port

Dass die **laufende Desktop-App** keinen Port bindet, lässt sich am
Prozessbaum prüfen:

```bash
npm run app:test:runtime
```

Das Skript [`scripts/app-runtime-noport.mjs`](../scripts/app-runtime-noport.mjs)
startet die gebaute Electron-App, ermittelt den kompletten Prozessbaum
(Eltern-, Renderer-, GPU- und Utility-Prozesse), ruft nach stabilem Start
`lsof -nP -p <pids>` auf und prüft die Ausgabe auf offene, gebundene oder
ausgehende Sockets, inklusive gebundener UDP-Ports. Die App muss den
Messzeitraum überleben. Stürzt sie gleich nach dem Start ab, gilt der Test als
gescheitert.

Fehlt ein Bildschirm oder ein Werkzeug (`lsof`/`pgrep`), meldet der Test „übersprungen“
mit Grund und nennt den manuellen Prüfweg.

- Exit `0` = sauber **oder** übersprungen (mit sichtbarer Meldung)
- Exit `1` = Verstoß (offener/gebundener/ausgehender Port) oder unerwarteter Crash

## Prüfweg 4: Isolationstest des Kernablaufs

```bash
npm run test:isolation
```

Der Netzwerk-Isolationstest
[`scripts/network-isolation-test.mjs`](../scripts/network-isolation-test.mjs)
ersetzt im laufenden Prozess **alle** Netz-Module (`node:net`, `node:tls`,
`node:http`, `node:https`, `node:dgram`, `node:dns` inkl. `lookup`/`resolve*`,
`node:dns/promises` sowie das globale `fetch`/undici und `WebSocket`): Jeder
Verbindungs-, Lausch- oder Auflösungsversuch wirft sofort einen markierten
Fehler und wird **mit Aufrufstelle** gezählt. Danach läuft der Kernablauf
`ingest → report → verify → export → readiness` mit dem ausgelieferten CLI-Code. Der
Test besteht, wenn jeder Schritt Exit `0` liefert **und** es **keinen**
Verbindungsversuch gab.

Der Test zeigt nur, dass **dieser** Ablauf keinen Socket öffnet. Er ersetzt Prüfweg 3
nicht und sieht keine Prozesse außerhalb von Node (z. B. vom Agenten gestartete
Programme).

## Prüfweg 5: Bordmittel des Betriebssystems

Am aussagekräftigsten ist die Prüfung von **außerhalb** des Programms, während AuditWall
läuft:

**macOS / Linux:**

```bash
# alle Sockets des AuditWall-Prozesses (PID zuvor mit ps/pgrep ermitteln)
lsof -nP -p <PID> -i
```

Eine leere Ausgabe (keine `TCP`/`UDP`-Zeilen) heißt: In diesem Moment gibt es keinen
offenen und keinen ausgehenden Socket.

**Linux (alternativ):**

```bash
ss -tunap | grep <PID>       # oder: netstat -tunap | grep <PID>
```

**Windows:**

Ressourcenmonitor öffnen (`resmon`) → Reiter **Netzwerk** → nach dem
AuditWall- oder Electron-Prozess filtern. Es dürfen keine aktiven Verbindungen oder
lauschenden Ports erscheinen.

## Prüfweg 6: Offline-Test

1. Trenn das Netzwerk (WLAN aus, Kabel ziehen, Flugmodus).
2. Benutz AuditWall normal weiter: Sessions ansehen,
   `report`, `verify`, `export`, `readiness`, `selftest` ausführen.
3. **Alle** Funktionen von AuditWall laufen weiter, es ist also auf keinen Server
   angewiesen.

Der aufgezeichnete Agent selbst kann offline ausfallen.

## Das Ergebnis ohne Vorwissen ablesen

Drei Beobachtungen genügen, zusammen sagen sie mehr als jede für sich:

1. **Der Selbsttest ist grün.** Öffne in der App die Ansicht „Netzwerk-Selbsttest“ oder
   führ `auditwall selftest` aus. „Bestanden“ heißt: Im Code und im laufenden Prozess
   wurde nichts gefunden.
2. **Ohne Internet läuft alles weiter.** Trenn die Verbindung, sieh dir Sessions an und
   erzeug einen Bericht. AuditWall braucht das Netz nicht.
3. **Ein unabhängiges Werkzeug findet nichts.** Jemand mit technischem Wissen führt
   `lsof -nP -p <PID> -i` aus (macOS/Linux) oder öffnet den Ressourcenmonitor
   (Windows). Die Liste der Verbindungen bleibt leer.

Das alles betrifft nur **AuditWall**. Ob **der Agent** mit seinem Anbieter spricht, ist
eine eigene Frage.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
