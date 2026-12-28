# Testleitfaden: AuditWall selbst prüfen

Dieser Leitfaden zeigt, wie du AuditWall mit eigenen Angriffen und Bordmitteln prüfst:
die Erkennung von Änderungen, die Prüfung signierter Packs, die Aussage „kein Port“, den
Abgleich des Schlüssel-Fingerprints und die Redaktion. Die Grenzen stehen jeweils dabei.

## Vorbereitung: eigene Testumgebung

Damit deine Versuche die echten Akten nicht berühren, setz einen eigenen
`AUDITWALL_HOME`:

```bash
export AUDITWALL_HOME="$(mktemp -d)/auditwall-test"
auditwall doctor          # legt Konfiguration + Schlüsselpaar in der Testumgebung an
```

Erzeug eine Test-Session, entweder über einen angebundenen Agenten oder von Hand über
`ingest`:

```bash
echo '{"event_type":"session.start","agent":{"name":"claude-code"}}' | auditwall ingest
echo '{"event_type":"prompt.user","prompt":"Bitte Tests fixen"}'     | auditwall ingest
echo '{"event_type":"session.end"}'                                  | auditwall ingest
auditwall sessions
```

## Test 1: eine Akte verändern

**These:** Jede nachträgliche Veränderung der Aufzeichnung wird von `verify`
erkannt und die erste Bruchstelle benannt.

1. Prüf eine unveränderte Session:

   ```bash
   auditwall verify <session>       # erwartet: gültig, Exit 0
   ```

2. Öffne `events.jsonl` der Session und verändere den
   Inhalt eines Events (z. B. einen Prompt oder einen Befehl). Weitere Angriffe:
   - ein Event **inhaltlich ändern**,
   - ein Event **löschen** (Truncation) oder **einfügen**,
   - die **Reihenfolge** zweier Events tauschen,
   - einen Eintrag in `hash-chain.jsonl` „passend" umschreiben,
   - eine Beleg-Datei unter `evidence/diffs/` austauschen (bei finalisierter
     Session vom Manifest gedeckt).

3. Prüf erneut:

   ```bash
   auditwall verify <session>       # erwartet: UNGÜLTIG, Exit 1, erste Bruchstelle
   ```

   `verify` rechnet die komplette Kette nach (jedes Event, Genesis-Regel),
   gleicht `events.jsonl` mit `hash-chain.jsonl` ab und rechnet bei finalisierten
   Sessions die Manifest-Datei-Hashes nach. Genannt wird Index, Event-ID und
   Grund der ersten Bruchstelle. Details: [`HASH-KETTE.md`](./HASH-KETTE.md).

**Grenze:** Wer den Rechner und den privaten Schlüssel kontrolliert, kann die **gesamte**
Kette neu berechnen und neu signieren (siehe [`THREAT-MODEL.md`](./THREAT-MODEL.md)).

## Test 2: Signiertes Audit-Pack (`verify --pack`)

**These:** Ein exportiertes Audit-Pack einer abgeschlossenen Session lässt sich auf
einem anderen Rechner prüfen, und **jede** Änderung daran macht es ungültig.

1. Exportier ein Pack und prüf es:

   ```bash
   auditwall export <session>
   auditwall verify --pack <pfad>/auditwall-audit-pack.zip   # erwartet: gültig
   ```

2. Verändere jeweils eine Kopie des Packs und prüf sie. Jede dieser
   Änderungen muss zu **UNGÜLTIG** führen:
   - eine Zeile in `events.jsonl` ändern,
   - eine Datei im `evidence/`-Baum austauschen oder einfügen,
   - `hash-chain.jsonl` verändern,
   - `manifest.json` anpassen (ohne gültige Neusignatur),
   - `manifest.sig` verändern oder durch eine Fremdsignatur ersetzen,
   - eine **zusätzliche, nicht im Manifest verankerte** Datei ins Pack legen.

   ```bash
   auditwall verify --pack <manipuliertes-pack.zip>          # erwartet: UNGÜLTIG
   ```

`verify --pack` rechnet die Hash-Kette nach, prüft die Ed25519-Signatur über die
kanonischen Bytes und lehnt jeden Pack-Eintrag ab, der nicht vom
Manifest gedeckt ist. Das gilt auch für die Belege unter `evidence/`.

## Test 3: kein Port, kein Netz

**These:** AuditWall öffnet keinen Port und sendet keine Daten.

Die Prüfwege stehen ausführlich in
[`NETZWERK-SELBSTTEST.md`](./NETZWERK-SELBSTTEST.md):

```bash
auditwall selftest              # statischer Scan + Laufzeit-Socket-Prüfung
npm run test:isolation          # Kernablauf mit ersetzten Netz-Modulen
npm run app:test:runtime        # laufende Desktop-App (öffnet ein Fenster)
```

Prüf zusätzlich mit Bordmitteln des Betriebssystems, während AuditWall läuft:

```bash
lsof -nP -p <PID> -i            # macOS/Linux: erwartet keine TCP/UDP-Zeilen
# Windows: Ressourcenmonitor (resmon) → Netzwerk → Prozess filtern
```

Oder **trenn das Netz** und benutz AuditWall weiter.

**Grenze:** Diese Tests betreffen nur AuditWall. Der **Agent** spricht weiter mit seinem
Anbieter.

## Test 4: Fingerprint abgleichen

**These:** Von wem ein Pack stammt, zeigt erst der Fingerprint des Schlüssels, bestätigt
über einen **zweiten Kanal**.

1. Lies auf dem erzeugenden Rechner den Fingerprint aus:

   ```bash
   auditwall doctor            # zeigt den Public-Key-Fingerprint (SHA-256)
   ```

2. Übermittle ihn auf einem **anderen Weg** als das Pack, zum Beispiel am Telefon, per
   verschlüsselter Nachricht oder persönlich.

3. Vergleich beim Prüfen den Fingerprint im Pack mit dem übermittelten.

Ohne diesen Abgleich könnte jemand ein verändertes Pack mit **eigenem** Schlüssel neu
signieren.

## Test 5: Quellstand prüfen

**These:** Die Prüfungen des Projekts laufen auch auf deinem Rechner durch, und die
Stückliste ist reproduzierbar.

```bash
npm run verify                  # Lint, Format, Typecheck, Tests, Guard
npm run sbom:generate           # Stückliste (SBOM) erzeugen
npm run sbom:hash               # ihr Hash, bei gleichem Lockfile immer derselbe
```

Mehr dazu in [`REPRODUZIERBARKEIT.md`](./REPRODUZIERBARKEIT.md).

## Test 6: Redaktion prüfen

**These:** Erkannte Secrets werden vor dem Speichern redigiert; ihr Rohwert
erscheint nie in der Akte.

1. Erzeug eine Session mit erfundenen Geheimnissen (z. B. ein
   falscher `AKIA…`-Key, ein `sk-ant-…`-artiger Wert, eine `.env`-Zeile und ein kurzes
   Passwort wie in `mysql -pgeheim`).
2. Läuft die Sitzung noch, erzeug die Timeline mit `auditwall report <session>`. Sieh dann
   in `events.jsonl`, `session.md`, `redactions.jsonl` und den Belegen nach:
   - Der Rohwert taucht **nirgends** auf, an seiner Stelle steht
     `[REDACTED:<muster>]`.
   - `redactions.jsonl` nennt nur Muster-ID, Schweregrad, Fundstelle und Zeit.
3. Probier auch die bekannten **Lücken** aus: über mehrere Felder verteilte Geheimnisse,
   Zugangsdaten ohne URL-Schema, ungewöhnliche Formate (siehe
   [`REDAKTION.md`](./REDAKTION.md), Abschnitt „Grenzen“).

## Übersicht

| Test | Erwartetes Ergebnis                                                     |
| ---- | ----------------------------------------------------------------------- |
| 1    | Manipulierte Session → `verify` UNGÜLTIG, erste Bruchstelle benannt     |
| 2    | Jede Pack-Manipulation → `verify --pack` UNGÜLTIG; sauberes Pack gültig |
| 3    | `selftest` und Isolationstest bestanden, `lsof` leer, läuft offline     |
| 4    | Fingerprint im Pack = übermittelter Fingerprint                         |
| 5    | `npm run verify` bestanden, SBOM-Hash bei Wiederholung gleich           |
| 6    | Kein Rohwert in der Akte und in `redactions.jsonl`                      |

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
