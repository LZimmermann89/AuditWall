# Beispiel-Belege (Demo-Session)

Dieser Ordner enthält **maschinell erzeugte Beispiel-Belege** einer
AuditWall-Sitzung. So siehst du vor der Installation, wie Akte und Berichte
aussehen. Ein Skript erzeugt sie ohne Netzwerk:

```bash
npm run build          # einmalig: packages/*/dist bauen
node scripts/demo-session.mjs --out docs/beispiele
```

Die Session gehört zum erfundenen Projekt „projekt-shop“. Sie umfasst den
Sessionstart, einen User-Prompt mit einem **erfundenen Deploy-Key** (wird
redigiert), einen **riskanten** Löschbefehl (`rm -rf build/`, Stufe „mittel“),
einen Testlauf (`npm test`), eine Antwort des Agenten und das Sessionende.

## Inhalt

| Datei                          | Beschreibung                                                      |
| ------------------------------ | ----------------------------------------------------------------- |
| `session.md`                   | Lesbare Timeline der Session                                      |
| `beleg-ansicht.md`             | Detailansicht eines einzelnen Ereignisses                         |
| `management-report.html`       | Bericht für Menschen ohne technischen Hintergrund (eine HTML-Datei) |
| `management-report.pdf`        | Derselbe Bericht als PDF                                          |
| `readiness.md` / `.html`       | Audit-Readiness-Report über den Workspace                         |
| `forensik-ecs.jsonl`           | Forensik- und SIEM-Export (ECS-JSONL), dazu Hash-Manifest und Feld-Mapping |
| `auditwall-audit-pack.zip`     | Signiertes Audit-Pack                                             |
| `events.jsonl`                 | Ereignisprotokoll (redigiert), Kern der Hash-Kette                |
| `verify.txt`                   | Ausgabe von `auditwall verify` (Ergebnis: GÜLTIG)                 |
| `tamper-demo.md`               | Anleitung: Manipulation wird sichtbar                             |

## Was bei jedem Lauf gleich bleibt

- **Gleich bis aufs Byte** sind die lesbaren Belege (`session.md`,
  `management-report.html`, `readiness.md`, `readiness.html` und das
  Forensik-Feld-Mapping). Das Skript nutzt dafür eine feste Uhr, einen festen Rechnernamen und ein fest
  eingebettetes Demo-Schlüsselpaar.
- **Bei jedem Lauf anders** sind die Kennungen der Ereignisse, denn sie
  enthalten einen Zufallsanteil. Damit ändern sich auch die Hashes in
  `events.jsonl` und `beleg-ansicht.md` und die Bytes von
  `auditwall-audit-pack.zip`. Das Pack ist trotzdem gültig signiert und lässt
  sich mit `auditwall verify --pack` prüfen.

Das eingebettete Demo-Schlüsselpaar ist öffentlich und **schützt nichts**. Nimm
es nie für echte Audit-Packs oder Releases.

> Diese Doku steht unter [CC BY 4.0](../LICENSE) (Namensnennung erforderlich).
