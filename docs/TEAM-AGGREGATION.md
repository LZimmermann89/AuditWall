# Team-Übersicht über einen gemeinsamen Ordner

AuditWall hat keinen Server. Für einen Überblick über mehrere Rechner genügt ein
**gemeinsamer Ordner** (Netzlaufwerk, Datei-Sync, USB-Stick): `auditwall push` legt
signierte Pakete darin ab, `auditwall team` prüft sie und zeigt eine Übersicht.

> Die Übersicht zeigt, was auf den Rechnern von Beschäftigten geschehen ist. Klär vorher
> Datenschutz und Mitbestimmung, siehe [`DATENSCHUTZ.md`](./DATENSCHUTZ.md), Abschnitt 5.

Wie du Akten in ein SIEM oder eine GRC-Plattform übernimmst, steht in
[`SIEM-GRC-BRUECKE.md`](./SIEM-GRC-BRUECKE.md).

```text
   Rechner A ─┐   auditwall push <ordner> --all        ┌─▶  auditwall team <ordner>
   Rechner B ─┼─▶  signierte, redigierte Packs (.zip) ─┤     · jedes Pack prüfen
   Rechner C ─┘        in EINEN geteilten Ordner        └─▶  · Tabelle + opt. HTML/PDF
        (nur Datei-IO: kein Server, kein Netz, kein Account, kein Port)
```

## Was dabei übertragen wird

- **Nur Dateien.** `push` schreibt Dateien, `team` liest Dateien. Beide öffnen keine
  Netzwerkverbindung und brauchen keinen Account. Wohin der Ordner synchronisiert wird,
  liegt bei dir.
- **Redigiert.** `push` exportiert immer das **redigierte** Pack. Der verschlüsselte
  Rohdaten-Tresor `evidence/snapshots/raw-vault/` wird **nie** mitgeschrieben.
- **Pseudonyme Rechnerkennung.** Statt des Hostnamens steht ein Hashwert davon im
  Manifest (`machine_name`). Wer die Hostnamen kennt, kann ihn zuordnen.

## So funktioniert es

### 1. Pushen (auf jedem Rechner)

```bash
# Alle finalisierten (versiegelten) Sessions in den geteilten Ordner legen:
auditwall push /pfad/zum/geteilten-ordner --all

# Oder gezielt eine einzelne Session:
auditwall push /pfad/zum/geteilten-ordner --session <sessionOrdnerOderId>
```

- **Dateiname:** `<workspace>__<machineHash8>__<sessionId>.zip`. Der
  Maschinen-Hash macht Packs verschiedener Rechner im selben Ordner
  kollisionsfrei.
- **Nur finalisierte Sessions.** Nur bei ihnen stehen Länge und Datei-Hashes im
  signierten Manifest. Offene Sessions werden **nicht** gepusht, weil sich dort die
  letzten Ereignisse unbemerkt entfernen ließen.
- **Mehrfach möglich.** Ein byte-identisches Pack am Ziel wird übersprungen. `push`
  ist deterministisch (Ed25519 über die kanonischen Manifest-Bytes), sodass ein
  erneuter Push derselben Session dasselbe Pack ergibt.
- **Fremde Packs werden nie überschrieben.** Liegt am selben Namen bereits ein
  **abweichendes** Pack (anderer Rechner/andere Person), meldet `push` einen
  **Konflikt** und lässt die vorhandene Datei unangetastet.

### 2. Aggregieren (wer den Überblick braucht)

```bash
auditwall team /pfad/zum/geteilten-ordner
auditwall team /pfad/zum/geteilten-ordner --out team-report.html
auditwall team /pfad/zum/geteilten-ordner --out team-report.pdf --trust trusted-signers.json
```

`team` liest **alle `*.zip`** des Ordners, prüft **jedes Pack**
(Hash-Kette, Manifest-Datei-Hashes, Ed25519-Signatur, wie
`auditwall verify --pack`) und gibt eine Tabelle aus:

- **Packs gültig / ungültig**, Maschinen (pseudonymisiert), Projekte, Zeitspanne,
- **je Maschine + Projekt:** Ereignisse, Datei-Änderungen, Kommandos, auffällige
  Aktionen (davon gesperrt oder abgelehnt), Bitten um Freigabe und Redaktionen,
- **Signer** mit Vertrauensstatus (siehe unten),
- eine **Zeile** für jedes ungültige Pack,
- eine **gesonderte Liste offener (nicht versiegelter) Sessions** (siehe unten).

> **Offene Sessions:** `team` liest **alle `*.zip`** im Ordner, auch Packs offener
> Sessions, die mit `auditwall export` erzeugt wurden. Sie sind signiert, aber ihre
> letzten Ereignisse lassen sich unbemerkt entfernen. `team` zählt sie mit, warnt mit
> einer `ACHTUNG`-Zeile und führt sie in einer eigenen Liste. Im Report steht dieselbe
> Kennzahl („Davon offen“).

Optional schreibt `--out` einen **lokalen** HTML- oder PDF-Report ohne externe
Quellen.

## Ungültige Packs

Ein Pack, das die Prüfung nicht besteht, wird **nicht mitgezählt**. Es erscheint in der
Liste der **ungültigen / nicht verankerten Packs** mit Begründung (z. B. „Hash-Kette
ungültig", „nicht verankerte Pack-Einträge"). Das betrifft:

- ein manipuliertes Pack (Byte gekippt, Event entfernt/geändert),
- ein Pack mit **eingeschleustem, nicht verankertem** Beleg,
- ein mit einem anderen Schlüssel neu signiertes Pack (siehe Trust-Grenze),
- ein kaputtes/gefährliches Archiv (Zip-Slip/Zip-Bomb → hart abgewiesen).

## Wem gehört ein Schlüssel?

Eine gültige Signatur belegt **nur, dass jemand den Schlüssel hatte**. Wer ein Pack
verändert, kann es mit einem **neuen** Schlüssel signieren. Die Signatur ist dann wieder
gültig, der **Fingerprint** aber ein anderer (siehe
[`BEWEISGRENZEN.md`](./BEWEISGRENZEN.md), Grenze 2).

`team` markiert einen Signer nur dann als **vertraut**, wenn sein Fingerprint in
einer optionalen **Trust-Datei** (`--trust`) steht, die das Team **über einen
zweiten Kanal** (Telefon, persönlich, signierte E-Mail) abgeglichen hat. Ohne
Trust-Datei ist jeder Signer **unbekannt**.

Format der Trust-Datei (beide Formen werden akzeptiert):

```json
{
  "sha256:aa:bb:cc:…": "Alice (Laptop Vertrieb)",
  "sha256:dd:ee:ff:…": "Bob (CI-Runner)"
}
```

```json
{
  "signers": [
    { "fingerprint": "sha256:aa:bb:cc:…", "name": "Alice" },
    { "fingerprint": "sha256:dd:ee:ff:…", "name": "Bob" }
  ]
}
```

Den Fingerprint eines Rechners zeigt `auditwall doctor` bzw. die Ausgabe von
`auditwall push` und `auditwall verify --pack`.

## Grenzen

1. **Nur was gepusht wurde.** Wer nicht pusht, taucht nicht auf.
2. **Eine Momentaufnahme.** Die Übersicht zeigt den Ordner zum Zeitpunkt des Aufrufs.
3. **„Vertraut“** heißt: Ein Mensch hat den Fingerprint über einen zweiten Kanal
   bestätigt.
4. **Löschen fällt nicht auf.** Ein verändertes Pack wird als **ungültig** gemeldet, ein
   gelöschtes fehlt einfach.

## Beispiel

```bash
# Auf jedem Rechner (nach Session-Ende):
auditwall push ~/team-audits --all

# Auf dem Auswertungs-Rechner (liest denselben Sync-Ordner):
auditwall team ~/team-audits --out ~/team-audits/uebersicht.html --trust ~/team-audits/trusted-signers.json
```

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
