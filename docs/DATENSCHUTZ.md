# Datenschutz: lokale Datenhaltung, DSGVO, Betriebsrat

AuditWall ist ein **lokales** Werkzeug. Alle Daten bleiben auf dem Rechner,
auf dem der Agent läuft. Es gibt keinen Server, keine Cloud, keine Telemetrie
und keinen Account. Dieses Dokument beschreibt, was gespeichert wird und wo, und
welche Fragen vor dem Einsatz mit Beschäftigten zu klären sind.

> **Zuerst klären, dann aufzeichnen:** Zeichnest du die Arbeit von Beschäftigten
> auf, sprich vorher mit den Zuständigen für Datenschutz und, falls vorhanden, mit
> dem Betriebsrat. Dieses Dokument ist eine technische Handreichung und **keine
> Rechtsberatung**.

## 1. Was AuditWall verarbeitet und wo

AuditWall zeichnet **beobachtbare Handlungen** einer Agent-Session auf:
Prompts, sichtbare Antworten, Tool-Aufrufe, Shell-Befehle, Dateiänderungen,
Git-Diffs, Policy-Entscheidungen und Redaktionsvorgänge. Diese Daten können
personenbezogene Daten enthalten (z. B. Namen in Prompts, Pfade mit
Benutzernamen, Inhalte bearbeiteter Dateien).

**Diese Verarbeitung findet ausschließlich lokal statt.** Es gibt

- **keinen Datentransfer** an das Projekt oder an Dritte,
- **keine Cloud-Speicherung**,
- **keinen offenen Port**,
- **keine Telemetrie / kein Phone-Home**,
- **keinen Account und kein Login**.

Wie du das selbst nachprüfst, steht in
[`NETZWERK-SELBSTTEST.md`](./NETZWERK-SELBSTTEST.md). Der Agent selbst (Claude Code,
Codex, Gemini CLI, Aider) spricht weiter mit seinem Anbieter. Darauf hat AuditWall
keinen Einfluss.

## 2. Lokale Datenhaltung (`~/AuditWall`)

Alle Audit-Daten liegen als Dateien in einem Ordner, eine Datenbank gibt es nicht
(Standard `~/AuditWall`, frei wählbar über `AUDITWALL_HOME`):

```text
~/AuditWall/
├── .auditwall/                 globale Konfiguration + lokales Schlüsselpaar
└── <workspace>/sessions/<datum>/<session>/
    ├── session.md              menschenlesbare Timeline (Derivat)
    ├── events.jsonl            maschinenlesbare Wahrheit (append-only)
    ├── hash-chain.jsonl        Hash-Kette (tamper-evident)
    ├── manifest.json           sekundäre Nachweise + Datei-Hashes
    ├── policy-decisions.jsonl  Policy-Entscheidungen
    ├── redactions.jsonl        Redaktionsprotokoll (nie das Secret selbst)
    └── evidence/               Diffs, Snapshots, Command-Output, Reports
```

Während einer Aktion liegt unter `.auditwall/git-vorstand/` eine kleine Datei mit
Namen, Größen, Zeiten und Prüfsummen der gerade geänderten Dateien des Projekts, ohne
deren Inhalt. Sie wird nach der Aktion gelöscht, nach einem Abbruch bei einer der
nächsten Aktionen, sobald sie älter als ein Tag ist.

Konsequenzen für den Datenschutz:

- **Kontrolle beim Betreiber.** Wer den Rechner kontrolliert, kontrolliert
  die Daten.
- **Auskunft:** Alle Akten liegen an einem Ort und sind im Klartext (JSONL/Markdown)
  einsehbar.
- **Löschen** heißt: den Ordner einer Sitzung löschen. Einzelne Zeilen lassen sich
  nicht entfernen, ohne dass die Prüfung der Akte fehlschlägt. An exportierte Pakete,
  die Team-Ablage und Datensicherungen musst du gesondert denken. Eine automatische
  Löschfrist gibt es nicht.
- **Zugriffskontrolle** erfolgt über die Dateisystemrechte des Betriebssystems.
  Akten, Einstellungen und Signaturschlüssel kann unter macOS und Linux nur der
  Benutzer lesen, der sie angelegt hat (Ordner `0700`, Dateien `0600`).
  `auditwall doctor` prüft das. Unter Windows gelten die Berechtigungen des
  Benutzerprofils. Administratoren kommen immer an die Daten.
- **Exporte an einem selbst gewählten Ort** (`--out`, Team-Ablage) erhalten die dort
  üblichen Rechte, denn sie sind zur Weitergabe gedacht. Wer sie lesen kann,
  bestimmt der Zielordner.

## 3. Redaktion: Geheimnisse unkenntlich machen

Secrets werden ab Werk **vor** dem Speichern erkannt und durch Platzhalter
(`[REDACTED:<muster>]`) ersetzt. Der Rohwert wird im Standardmodus **nie** gespeichert und ist nicht
wiederherstellbar. Protokolliert wird nur, **dass** etwas redigiert wurde
(Muster-ID, Schweregrad, Fundstelle, Zeit), **nie** das Secret selbst. Namen und andere Personenangaben in
Prompts oder Dateien erkennt die Redaktion nicht.

Drei Modi steuern die Datentiefe (Details: [`REDAKTION.md`](./REDAKTION.md)):

| Modus                             | Verhalten                                                  | Wofür                                 |
| --------------------------------- | ---------------------------------------------------------- | ------------------------------------- |
| **Modus 1: Minimal**              | nur Metadaten (Toolname, Zeit, Pfade, Exit-Code) bleiben   | so wenig Daten wie möglich            |
| **Modus 2: Standard** _(Default)_ | alle Inhalte durchlaufen den Secret-Scan; Funde redigiert  | Voreinstellung                        |
| **Modus 3: Vollbeleg**            | wie Modus 2 + Rohdaten **lokal AES-256-GCM-verschlüsselt** | Analyse von Vorfällen, mit Passphrase |

Modus 3 legt Rohdaten nur verschlüsselt ab und exportiert sie nur nach
ausdrücklicher Bestätigung.

Kein Scanner erkennt alle Geheimnisse. Welche Lücken bekannt sind, steht in
[`REDAKTION.md`](./REDAKTION.md), Abschnitt „Grenzen“.

## 4. Rollen nach DSGVO (typische Einordnung)

Setzt ein Betrieb AuditWall ein, entscheidet üblicherweise **der Betrieb** über Zweck
und Mittel der Aufzeichnung und ist damit Verantwortlicher im Sinne von Art. 4 Nr. 7
DSGVO. Das Projekt AuditWall erhält keine Daten und hat keinen Zugriff darauf.

Welche Rechtsgrundlage passt und ob eine Betriebsvereinbarung nötig ist, hängt vom
Einsatz ab. Das klärst du mit den Zuständigen in deinem Betrieb.

## 5. Beschäftigte und Betriebsrat

AuditWall zeichnet auf, was der Agent tut. Dabei entstehen auch Daten über den Menschen,
der ihn bedient: Prompts im Wortlaut, Zeitpunkte, Projekte und eine Kennung des Rechners, gebildet als
Hashwert aus dem Hostnamen. Wer den Hostnamen kennt, kann sie zuordnen. Daraus lassen
sich Rückschlüsse auf Verhalten und Leistung ziehen, auch wenn das nicht der Zweck ist.
Bei technischen Einrichtungen, die sich dafür eignen, hat der Betriebsrat in der Regel
mitzubestimmen (§ 87 Abs. 1 Nr. 6 BetrVG).

Das hilft im Gespräch:

- **Offen aufzeichnen.** Beschäftigte wissen vorher, dass und wofür aufgezeichnet wird.
- **Selbst nachsehen lassen.** Quellcode, Selbsttest und die erzeugten Dateien sind
  einsehbar.
- **Zweck festlegen**, zum Beispiel Nachvollziehbarkeit von KI-Aktionen und Aufklärung
  von Vorfällen. Eine Leistungsbewertung ausschließen.
- **Redaktionsmodus wählen.** Modus 1 speichert keine Prompts im Wortlaut.
- **Fristen und Zugriff regeln:** Wer sieht die Akten, wann werden sie gelöscht?
- **Grenzen kennen:** Die Akte ist kein lückenloser Nachweis (siehe
  [`BEWEISGRENZEN.md`](./BEWEISGRENZEN.md)).

## 6. Zusammenfassung

| Frage                              | Antwort                                                                                            |
| ---------------------------------- | -------------------------------------------------------------------------------------------------- |
| Werden Daten an Dritte übertragen? | Nein, AuditWall sendet nichts.                                                                     |
| Wo liegen die Daten?               | Lokal in `~/AuditWall` auf dem Gerät des Betreibers.                                               |
| Werden Secrets gespeichert?        | Erkannte nicht, nur Platzhalter. Unerkannte können in der Akte stehen (`REDAKTION.md`, „Grenzen“). |
| Erhält das Projekt Zugriff?        | Nein. Kein Datenfluss, kein Account, keine Telemetrie.                                             |
| Wie lösche ich?                    | Ordner der Sitzung löschen, dazu Exporte, Team-Ablage und Datensicherungen.                        |
| Was bleibt außen vor?              | Der **Agent** spricht weiter mit seinem Anbieter. Das liegt außerhalb von AuditWall.               |

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
