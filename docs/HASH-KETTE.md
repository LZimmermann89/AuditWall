# Hash-Kette

Dieses Dokument beschreibt, wie AuditWall die Integrität seiner Audit-Events
belegt: die deterministische Kanonisierung, den Aufbau der Hash-Kette, die
Genesis-Regel und den Prüfablauf von `verify`. Es erklärt auch, warum das Ergebnis
**tamper-evident, aber nicht tamper-proof** ist.

## 1. Beteiligte Dateien

Jede Session liegt als Ordner im Audit-Root (Standard: `~/AuditWall`,
überschreibbar über die Umgebungsvariable `AUDITWALL_HOME`):

| Datei              | Inhalt                                                                                | Beweiskraft                            |
| ------------------ | ------------------------------------------------------------------------------------- | -------------------------------------- |
| `events.jsonl`     | Eine Zeile pro Event, das **volle** Event inklusive `integrity`-Block                 | maßgeblicher, maschinenlesbarer Inhalt |
| `hash-chain.jsonl` | Eine Zeile pro Event, nur `{event_id, prev_event_hash, event_hash}`                   | Kettenprotokoll                        |
| `manifest.json`    | Sekundäre Nachweise (Schema-Version, Redaktionsmodus, Datei-Hashes nach Abschluss, …) | Sitzungs-Manifest                      |
| `session.md`       | Menschenlesbare Timeline                                                              | abgeleitet, nicht Teil der Hash-Kette  |

Beide JSONL-Dateien werden ausschließlich **append-only** beschrieben
(Datei-Flag `O_APPEND`). Bestehende Zeilen werden nie verändert, jedes Event
ist genau eine Zeile.

## 2. Kanonisierung (vereinfachtes RFC-8785-Prinzip)

Ein Hash ist nur nachrechenbar, wenn jedes Programm dasselbe Event
byte-identisch serialisiert. AuditWall verwendet dafür `canonicalJson`:

1. **Schlüssel-Reihenfolge:** Objekt-Schlüssel werden rekursiv alphabetisch
   sortiert (UTF-16-Code-Unit-Reihenfolge, also die Standard-Sortierung von
   JavaScript-Strings ohne Locale-Einfluss).
2. **Kein Whitespace:** Die Ausgabe enthält keine Einrückungen und keine
   Leerzeichen nach `:` oder `,`.
3. **UTF-8:** Strings werden nach JSON-Regeln maskiert; Nicht-ASCII-Zeichen
   (Umlaute, Emoji, …) bleiben unmaskiert erhalten und werden beim Schreiben
   UTF-8-kodiert.
4. **Strikte Ablehnung:** Nicht-JSON-Werte (`NaN`, `Infinity`, `BigInt`,
   Funktionen, Symbole, Klasseninstanzen wie `Date`, zirkuläre Referenzen)
   führen zu einem Fehler, statt still verfälscht zu werden. Objekt-Einträge
   mit dem Wert `undefined` werden, wie bei `JSON.stringify`, ausgelassen.

Beispiel:

```json
{ "b": 1, "a": { "z": true, "ä": "Ünïcode" } }
```

wird kanonisch zu:

```json
{ "a": { "z": true, "ä": "Ünïcode" }, "b": 1 }
```

## 3. Konstruktion der Hash-Kette

Jedes Event erhält einen `integrity`-Block mit zwei Werten:

```text
event_hash = "sha256:" + hex( sha256( prev_event_hash + "\n" + canonicalJson(eventOhneIntegrity) ) )
```

- `eventOhneIntegrity` ist das Event **ohne** den `integrity`-Block, der Hash
  kann sich nicht selbst enthalten.
- `prev_event_hash` ist der `event_hash` des unmittelbar vorhergehenden Events.
- Zwischen Vorgänger-Hash und kanonischem JSON steht genau ein `\n` (LF).
- Alle Hashes werden klein-hexadezimal mit dem Präfix `sha256:` notiert.

### Genesis-Regel

Das erste Event einer Session hat keinen Vorgänger. Sein `prev_event_hash`
wird deterministisch aus der Session-ID abgeleitet:

```text
prev_event_hash = "sha256:" + hex( sha256( "auditwall-genesis:" + session_id ) )
```

Dadurch ist auch der Anfang der Kette an die Session gebunden: Events lassen
sich nicht unbemerkt aus einer Session in eine andere verschieben.

### Kettenwirkung

Weil jeder `event_hash` den Vorgänger-Hash einschließt, verändert **jede**
nachträgliche Manipulation einer Zeile alle nachfolgenden Hashes:

```text
Genesis ──▶ Event 1 ──▶ Event 2 ──▶ Event 3 ──▶ …
   │            │           │           │
   └── hash ────┴── hash ───┴── hash ───┘   (jeder Hash umfasst den vorherigen)
```

## 4. Was `verify` prüft

`verifyChain` (bzw. `auditwall verify`) führt vier Prüfungen durch:

1. **Zeilenweise Konsistenz:** `events.jsonl` und `hash-chain.jsonl` müssen
   dieselbe Anzahl Zeilen haben; pro Zeile müssen `event_id`,
   `prev_event_hash` und `event_hash` in beiden Dateien übereinstimmen.
2. **Neuberechnung:** Für jedes Event wird der `event_hash` aus dem erwarteten
   Vorgänger-Hash und dem kanonisch serialisierten Event **neu berechnet** und
   mit den gespeicherten Werten verglichen. Es wird also nicht nur geprüft,
   „ob die Kette in sich stimmt", sondern ob die Inhalte zu den Hashes passen.
3. **Genesis-Prüfung mit Manifest-Bindung:** Der `prev_event_hash` des ersten
   Events muss dem Genesis-Hash der Session-ID entsprechen. Zusätzlich muss
   `manifest.session.session_id` (falls ein Manifest vorliegt) exakt der
   session_id des ersten Events entsprechen, das Manifest ist damit an die
   Kette gebunden. Eine nachträglich geänderte Session-ID im Manifest (oder
   ein untergeschobenes Manifest einer fremden Session) wird als **ungültig**
   gemeldet.
4. **Manifest-Anker (nur finalisierte Sessions):** Trägt das Manifest ein
   `finalized_at`, wird zusätzlich erzwungen, dass (a) die Kettenlänge exakt
   `manifest.hash_chain.event_count` entspricht, (b) die SHA-256-Datei-Hashes
   von `events.jsonl` und `hash-chain.jsonl` zu `manifest.files` passen und
   (c) das **letzte** Event ein `session.end`-Event ist. Ohne `session.end`
   verweigert `finalizeSession` den Abschluss.

Prüfung 4 richtet sich gegen **Suffix-Truncation**: das gemeinsame Kürzen
beider JSONL-Dateien um die letzten Zeilen. Die Restkette bliebe dabei in sich
konsistent, erst der im Manifest verankerte Kettenabschluss macht die Kürzung
einer finalisierten Session erkennbar.

Zusätzlich enthält Prüfung 4 eine **Downgrade-Erkennung**: Setzt ein
Angreifer `finalized_at` einer finalisierten Session auf `null` zurück, um
die Truncation-Prüfungen zu umgehen, verraten ihn die übrigen
Finalisierungs-Spuren im Manifest: eine legitim offene Session hat immer
`files = {}`, `hash_chain.valid = null` und `hash_chain.event_count = 0`.
Ein „offenes" Manifest mit befüllter `files`-Map, gesetztem
`hash_chain.valid` oder einem `event_count` oberhalb der tatsächlichen
Kettenlänge wird als **ungültig/verdächtig** gemeldet. Wer den Downgrade
verschleiern will, muss auch diese Felder auf den Offen-Zustand
zurücksetzen. Davor schützt nur ein vorher exportiertes, signiertes Audit-Pack
(siehe Abschnitt 5).

### Fortgesetzte Sitzungen

An eine abgeschlossene Akte wird nichts mehr angehängt. Setzt ein Agent die Sitzung
später fort, entsteht eine **Folgeakte** mit derselben Session-ID. Ihr erstes Ereignis
nennt unter `start.continues` den Ordner der früheren Akte und den Hash ihres letzten
Ereignisses. Dieser Verweis liegt in der Kette der Folgeakte.

`auditwall verify` geht über diese Verweise zurück bis zur ersten Akte:

- Ist eine frühere Akte verändert oder ausgetauscht, lautet das Ergebnis `UNGÜLTIG`
  (Exit 1).
- Liegt sie nicht mehr im Audit-Ordner, etwa nach Ablauf einer Aufbewahrungsfrist,
  steht das in der Ausgabe. Die vorhandene Akte bleibt für sich gültig.

Umgekehrt weiß eine frühere Akte nichts von ihrer Fortsetzung. Fehlt die jüngste Akte
einer Sitzung, zeigen die übrigen das nicht an.

**Symlink-Schutz (Pfad-Containment):** `events.jsonl` und
`hash-chain.jsonl` werden nur als **reguläre Dateien** beschrieben. Vor
jedem Anhängen prüft der Store per `lstat` (und öffnet, wo das
Betriebssystem es anbietet, mit `O_NOFOLLOW`), dass kein Symlink Events
aus dem Audit-Verzeichnis heraus in eine fremde Datei umlenkt; ein
vorgefundener Symlink führt zum Abbruch mit Fehlermeldung.

Das Ergebnis ist entweder `gültig` oder `ungültig` mit dem **0-basierten
Index der ersten Bruchstelle**, der betroffenen Event-ID und einer
Begründung. Erkannt werden damit unter anderem:

- nachträglich **geänderte** Zeilen (neu berechneter Hash weicht ab),
- **gelöschte** Zeilen (Vorgänger-Hash des Folge-Events passt nicht mehr,
  zusätzlich weicht die Zeilenanzahl ab),
- **eingefügte** Zeilen (Ketten- und Zeilenkonsistenz brechen),
- Manipulationen an `hash-chain.jsonl` selbst (Abgleich mit `events.jsonl`
  schlägt fehl).

`session.md` gehört **nicht** zur Kette: Die Datei lässt sich jederzeit neu aus den
Events erzeugen. Bis zum Abschluss steht dort nur ein
Hinweis, `auditwall report` erzeugt einen Zwischenstand. Ihr SHA-256-Hash wird beim
Abschluss der Session zusätzlich im `manifest.json` festgehalten. Danach schreibt
`auditwall report` die Datei nur noch neu, wenn derselbe Hash herauskommt.

## 5. Tamper-evident, nicht tamper-proof

Die Hash-Kette macht Manipulationen **erkennbar** (tamper-evident), aber nicht
**unmöglich** (tamper-proof):

- Ein lokaler Administrator, der die Maschine kontrolliert, kann grundsätzlich
  Programm, Logs, Systemzeit, Schlüssel und Dateien verändern, also
  auch eine komplette Kette konsistent **neu berechnen**.
- **Offene Sessions lassen sich kürzen.** Solange eine Session nicht finalisiert ist,
  gibt es keinen Anker im Manifest (`event_count`, Datei-Hashes,
  `session.end`-Abschluss). Entfernt jemand die letzten Zeilen beider JSONL-Dateien,
  bleibt die Restkette in sich gültig, und die Kette allein zeigt es **nicht**. Bei
  **finalisierten** Sessions erkennt Prüfung 4 die Kürzung, solange das Manifest nicht
  ebenfalls gefälscht wird.
- **Das Manifest im Session-Ordner ist nicht signiert.** Angaben, die weder per
  Datei-Hash noch per Konsistenzprüfung an die Kette gebunden sind (z. B.
  `redaction_mode`, `machine_name`, `agent`, `started_at`, `repo_hash`,
  `network_selftest`), sind dort **nicht** gegen nachträgliche Änderung geschützt.
  `session.session_id` ist über den Genesis-Hash gebunden. `auditwall verify` meldet
  deshalb „Hash-Kette und verankerte Dateien unverändert“ und nicht mehr.
- **Die Signatur kommt mit dem Audit-Pack.** `auditwall export` signiert das Manifest,
  und damit auch die Kettenlänge, mit dem lokalen **Ed25519-Schlüssel**
  (`manifest.sig`). Wer eine exportierte Akte nachträglich ändert, müsste neu
  signieren. Das fällt auf, wenn der Empfänger den Schlüssel-Fingerprint vorab über
  einen anderen Weg erhalten hat.
- Externe Zeitstempel (RFC 3161) und Schlüssel auf eigener Hardware bringt AuditWall
  nicht mit.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
