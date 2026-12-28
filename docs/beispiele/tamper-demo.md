# Tamper-Demo: Manipulation wird sichtbar

Diese Demo beantwortet in unter einer Minute eine Frage:

> **Was passiert, wenn jemand die aufgezeichnete Akte nachträglich ändert?**

`auditwall verify` rechnet die Akte nach und meldet die Änderung. Verhindern
kann AuditWall sie nicht: Wer auf eine lokale Datei schreiben darf, kann sie
auch ändern. Die Akte ist damit _tamper-evident_ (Änderungen fallen auf) und
nicht _tamper-proof_ (Änderungen wären unmöglich).

---

## Wie das funktioniert

Jedes Ereignis trägt eine **Prüfsumme (Hash)**, in die auch die Prüfsumme des
**vorherigen** Ereignisses eingeht. So entsteht eine Kette. Ändert jemand ein
einziges Zeichen in einem Ereignis, passt dessen Prüfsumme nicht mehr.
Zusätzlich hält ein **Manifest** die Prüfsummen aller Beweisdateien fest, auch
die der Diffs. `verify` rechnet alles neu und meldet jede Abweichung. Mehr dazu:
[`docs/HASH-KETTE.md`](../HASH-KETTE.md).

---

## Demo ausführen

```bash
npm run build            # einmalig: packages/*/dist bauen
npm run demo:tamper
# oder mit Optionen:
node scripts/demo-tamper.mjs --keep-home   # Wegwerf-Ordner zum Stöbern behalten
node scripts/demo-tamper.mjs --quiet       # nur Ergebnis-Matrix und Fazit
```

Die Demo läuft ohne Netzwerk. Sie legt ein **Wegwerf-`AUDITWALL_HOME`** und ein
**Wegwerf-Git-Repo** im Temp-Ordner des Systems an und löscht beide am Ende.
Deine Akten (`~/AuditWall`) und `~/.claude` bleiben **unberührt**.

---

## Was die Demo Schritt für Schritt tut

1. **Aufzeichnen.** Der Hook-Runner (`auditwall hook`, derselbe Weg wie im
   Alltag) zeichnet eine Beispielsitzung auf: Sitzungsstart, ein User-Prompt,
   eine Dateiänderung an `app.txt` mit einem im Manifest verankerten Diff, ein
   Testlauf `npm test`, die Antwort und das Sitzungsende. Das ergibt
   **12 Ereignisse**.

2. **Prüfung ohne Änderung.** `verify` auf die unveränderte Akte: **GÜLTIG**.

3. **Drei Fälschungen**, jede an einer **frischen Kopie** der Akte:

   | Fall | Fälschung                                                       | Was `verify` erkennt                                    |
   | ---- | -------------------------------------------------------------- | ------------------------------------------------------- |
   | 1    | **Ein Feld ändern**: das protokollierte Kommando `npm test` auf `npm run deploy:prod` umschreiben | Die neu berechnete Prüfsumme des Ereignisses passt nicht mehr, die **Kette ist gebrochen** |
   | 2    | **Eine Zeile entfernen**: den User-Prompt aus `events.jsonl` löschen | Ein Kettenglied fehlt, die **Kette ist gebrochen** |
   | 3    | **Einen Beleg austauschen**: den Diff unter `evidence/diffs/` durch einen anderen ersetzen | Der Datei-Hash weicht vom Manifest ab |

   Jede dieser Fälschungen führt zu **UNGÜLTIG**.

4. **Auswertung.** Die Demo endet nur dann mit Exit-Code 0, wenn die
   unveränderte Akte gültig ist **und** alle drei Fälschungen ungültig sind.
   Sonst endet sie mit Exit-Code 1 und nennt den abweichenden Fall.

---

## Beispielausgabe

```text
AuditWall: Reproduzierbare Tamper-Demo
========================================

Sandbox-HOME:      /tmp/auditwall-tamper-home-XXXXXX
Wegwerf-Git-Repo:  /tmp/auditwall-tamper-repo-XXXXXX

[1] Zeichne eine saubere Session über »auditwall hook« auf …
    Aufgezeichnet: 12 Events, Evidenz-Diff evt_….diff im Manifest verankert.

[2] Führe die Prüf-Fälle aus (jeder auf einer frischen Kopie) …

    Fall 0 (UNVERÄNDERT): nichts verändert
      → verify Exit 0 = GÜLTIG

    Fall 1 (Event-Feld geändert): Kommando im Bash-Event von »npm test« auf »npm run deploy:prod« geändert
      → verify Exit 1 = UNGÜLTIG

    Fall 2 (Event-Zeile entfernt): prompt.user-Zeile aus events.jsonl entfernt (hash-chain.jsonl unverändert)
      → verify Exit 1 = UNGÜLTIG

    Fall 3 (Evidenz-Diff getauscht): Evidenz-Diff evt_….diff durch gefälschten Inhalt ersetzt
      → verify Exit 1 = UNGÜLTIG

Ergebnis-Matrix:
  Fall  Manipulation             erwartet   verify     ok
  ----  -----------------------  ---------  ---------  ---
  0     UNVERÄNDERT              gültig     GÜLTIG     ✓
  1     Event-Feld geändert      ungültig   UNGÜLTIG   ✓
  2     Event-Zeile entfernt     ungültig   UNGÜLTIG   ✓
  3     Evidenz-Diff getauscht   ungültig   UNGÜLTIG   ✓

  Fall 1 erkannt: event_hash stimmt nicht mit dem neu berechneten Hash überein (Event-Inhalt wurde verändert)
  Fall 2 erkannt: prev_event_hash des Events weicht vom erwarteten Kettenwert ab (Zeile geändert, gelöscht oder eingefügt)
  Fall 3 erkannt: Manifest-Datei-Hash weicht ab

Fazit: 4/4 Erwartungen erfüllt, die unveränderte Session ist GÜLTIG, alle drei Manipulationen sind UNGÜLTIG. Nachträgliche Änderungen fallen bei der Prüfung auf. ✓
```

Kennungen (`evt_…`), Prüfsummen und Temp-Pfade sind bei jedem Lauf anders. Die
Ergebnisse und die Exit-Codes bleiben gleich.

---

## Selbst nachprüfen

Mit `--keep-home` bleiben die Kopien liegen, und du kannst jede einzeln prüfen:

```bash
node scripts/demo-tamper.mjs --keep-home
# <HOME> = Sandbox-Pfad aus der letzten Ausgabezeile
export AUDITWALL_HOME=<HOME>
node packages/cli/dist/bin.js verify "$AUDITWALL_HOME/kopien/00-unveraendert"  # Exit 0, GÜLTIG
node packages/cli/dist/bin.js verify "$AUDITWALL_HOME/kopien/01-event-feld"    # Exit 1, UNGÜLTIG
```

`verify` nennt bei jeder ungültigen Akte die **erste Bruchstelle** mit Position,
Ereignis-ID und Grund.

---

## Grenzen

- **Eine komplett neu berechnete Kette erkennt `verify` im Session-Ordner
  nicht.** Wer alle Dateien ändern darf und Kette samt Manifest neu berechnet,
  hinterlässt eine in sich stimmige Akte. Dagegen hilft das signierte Audit-Pack
  (`auditwall export`), das du früh an eine zweite Stelle legst und dessen
  Fingerprint du abgleichst. Siehe [`docs/HASH-KETTE.md`](../HASH-KETTE.md) §4 und
  [`docs/BEWEISGRENZEN.md`](../BEWEISGRENZEN.md).
- **Gleiches Verhalten, andere Bytes.** Ereignis-IDs enthalten einen
  Zufallsanteil. Die Demo prüft deshalb Ergebnisse und Exit-Codes und keine
  festen Prüfsummen.

---

> Diese Doku steht unter [CC BY 4.0](../LICENSE) (Namensnennung erforderlich).
