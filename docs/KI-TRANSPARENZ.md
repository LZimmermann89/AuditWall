# KI-Transparenz: was AuditWall zeigt und was nicht

AuditWall macht nachvollziehbar, was ein KI-Coding-Agent getan hat. Dieses Dokument
grenzt ab, was davon belegt ist und was sich aus einer Akte nicht ablesen lässt.

> **AuditWall zeigt beobachtete Handlungen. Die Gedanken eines Modells zeigt es nicht.**

## Was AuditWall zeigt

- **Eingaben:** die Prompts, die der Agent bekommen hat.
- **Sichtbare Ausgaben:** die Antworten, die der Agent gezeigt hat.
- **Tool-Aufrufe:** welche Werkzeuge aufgerufen wurden, mit Parametern (redigiert) und
  Ergebnissen, einschließlich Fehlern.
- **Shell-Befehle** und, soweit der Agent es meldet, ob sie gescheitert sind.
- **Dateiänderungen und Git-Diffs.**
- **Policy-Entscheidungen:** was erlaubt, nachgefragt oder gesperrt wurde.
- **Redaktionen:** dass ein Secret erkannt und ersetzt wurde (Muster, Ort, Zeit), nie der
  Wert selbst.

Die Erklärsätze in App und Berichten entstehen aus festen Vorlagen, ohne Sprachmodell.
Sie beschreiben, was in den Ereignissen steht, und verweisen auf den Beleg.

## Was AuditWall nicht zeigt

### Die Gedanken der KI

Die interne Gedankenkette eines Modells ist für AuditWall nicht sichtbar. Warum ein Agent
etwas getan hat, steht nicht in der Akte.

### Ob der Agent Daten sendet

AuditWall selbst bleibt offline (nachprüfbar, siehe
[`NETZWERK-SELBSTTEST.md`](./NETZWERK-SELBSTTEST.md)). Der Agent spricht weiter mit seinem
Anbieter. Was er dabei überträgt, hängt von ihm und seinen Einstellungen ab.

### Manipulationen durch den Administrator des Rechners

Wer den Rechner kontrolliert, kann Programm, Akten, Uhrzeit und Schlüssel verändern.
AuditWall ist **tamper-evident**: Änderungen an einer bestehenden Akte werden durch
Hash-Kette und Signatur erkennbar. **Tamper-proof** ist es nicht (siehe
[`HASH-KETTE.md`](./HASH-KETTE.md) und [`THREAT-MODEL.md`](./THREAT-MODEL.md)).

### Jede Wirkung eines Befehls

Startet ein Agent einen Shell-Befehl, sieht der Hook zunächst **den Befehl**. Was er an
Dateien ändert, sieht der Hook nur indirekt, indem er das Git-Projekt vor und nach der
Aktion vergleicht. Änderungen außerhalb eines Git-Projekts bleiben unbelegt.

## Sonderfall: ausgegebenes Reasoning

Manche Agenten geben zusätzlich zur Antwort einen **Reasoning-Text** aus, bei Claude Code
zum Beispiel die `thinking`-Blöcke im Sitzungs-Transkript. Liegt ein solcher Text vor,
hält AuditWall ihn als eigenes Ereignis fest (`assistant.reasoning`):

- **Es ist eine Modell-Ausgabe.** Schema, App und Bericht beschriften sie als
  „Modell-Ausgabe, keine internen Gedanken“.
- **Der Text kann unvollständig oder irreführend sein.** Er belegt, _was der Agent
  ausgegeben hat_, nicht, _warum_ er etwas getan hat.
- **Oft gibt es ihn nicht.** Je nach Modell und Einstellung steht im Transkript nur eine
  verschlüsselte Signatur. Dann hält AuditWall nichts fest, auch nicht die Signatur.
- **Er wird redigiert** wie jeder andere Inhalt.
- **Nur bei Claude Code.** Für Codex, Gemini CLI und Aider wird kein Reasoning erfasst.
- **In der App ist er eingeklappt.**

## Weitere Grenzen

- **Die Abdeckung ist je Agent verschieden.** Codex liefert keine Exit-Codes und keine
  Websuche, und statt einer Rückfrage erscheint dort nur eine Warnung. Gemini CLI
  liefert keine Kennung je Aufruf, Aider nur Metadaten im Nachhinein (siehe
  [`ADAPTER-ABDECKUNG.md`](./ADAPTER-ABDECKUNG.md)).
- **Die Einstufung von Shell-Befehlen ist nicht lückenlos.** Bekannte Gefahren werden auch
  hinter Hüllbefehlen wie `sudo` oder `env` erkannt, ein unbekannter Hüllbefehl nicht
  (siehe [`POLICY.md`](./POLICY.md)).
- **Die Redaktion ist nicht lückenlos** (siehe [`REDAKTION.md`](./REDAKTION.md)).
- **Erfasst wird nur, was die Hooks sehen.**

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
