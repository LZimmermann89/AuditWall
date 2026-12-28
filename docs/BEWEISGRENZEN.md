# Beweisgrenzen

Dieses Dokument beschreibt, **was eine Akte von AuditWall belegt und was nicht**. Es
geht um zwei Grenzen, die jedes lokale Werkzeug dieser Art hat. Mehr Code hebt sie
nicht auf, ein sorgfältiger Ablauf verkleinert sie:

1. **Vollständigkeit:** Ein freiwillig gestarteter, lokaler Rekorder sieht nur, was
   an ihm vorbeiläuft.
2. **Vertrauensanker:** Die Hash-Kette schützt eine _bestehende_ Akte. Sie
   verhindert nicht, dass jemand mit dem Schlüssel eine ganz neue anlegt.

Auch hier gilt **tamper-evident, nicht tamper-proof**: Nachträgliche Änderungen werden
_erkennbar_, technisch _unmöglich_ sind sie nicht. Alle Grenzen im Überblick stehen in
[`THREAT-MODEL.md`](./THREAT-MODEL.md) (Abschnitte 4.1 bis 4.5), Aufbau und Prüfablauf
der Kette in [`HASH-KETTE.md`](./HASH-KETTE.md).

## 1. Grenze 1: Vollständigkeit

> AuditWall belegt, **was er gesehen hat**. Er kann nicht belegen, dass er
> **alles** gesehen hat.

AuditWall ist ein **freiwillig gestarteter, rein lokaler Rekorder**. Er
zeichnet einen Agentenlauf nur dann auf, wenn er für diesen Lauf auch aktiv ist
(Hook installiert, Session gestartet, Projekt im Monitor). Läuft derselbe Agent
**ohne** AuditWall (in einem anderen Verzeichnis, auf einer anderen
Maschine, mit deinstalliertem Hook, in einer parallelen Shell), entsteht
**kein Eintrag**.

Werden die Hooks in einer laufenden Claude-Code-Sitzung abgeschaltet, steht das
als letzter Eintrag in der Akte (siehe
[`CLAUDE-ADAPTER.md`](./CLAUDE-ADAPTER.md), „Abgeschaltete Aufzeichnung“). Was
danach geschieht, fehlt. Fehlt dieser Eintrag, belegt das keine Vollständigkeit.

Daraus folgt:

- **Was vorhanden ist, ist belegt.** Jede aufgezeichnete Handlung liegt
  tamper-evident in der Akte; ihre nachträgliche Veränderung wird erkennbar.
- **Was fehlt, ist nicht widerlegt.** Aus dem Fehlen eines Eintrags folgt
  **nicht**, dass eine Handlung nicht stattgefunden hat. Ein nicht aufgezeichneter
  Lauf ist mit AuditWall allein **nicht** auszuschließen.

Das liegt an der Bauart eines lokalen Rekorders. Er
sitzt **neben** dem Agenten (per Hook/Beobachtung), nicht **zwingend im
einzigen Pfad** zwischen Agent und Betriebssystem.

### Zum Vergleich: Gateways

Diese Lücke schließt nur ein **erzwungener Pfad**: Eine Gateway-, Proxy- oder Kernel-Sandbox-Schicht liegt so
_zwischen_ Agent und Außenwelt, dass **jede** Aktion physisch durch sie
hindurch muss. Ein solcher Ansatz kann „kein Eintrag, also keine Aktion“ belegen,
braucht dafür aber tiefere Systemintegration und mehr Betriebsaufwand.

AuditWall greift nicht ins System ein (kein Netz, kein Port, keine
Kernel-Komponente, siehe [`NETZWERK-SELBSTTEST.md`](./NETZWERK-SELBSTTEST.md)). Dafür
bleibt diese Grenze.

### Was AuditWall leistet

- **Innerhalb** eines aufgezeichneten Laufs hält die Akte fest, was der Agent über
  seine Hooks meldet. Was je Agent fehlt, steht in
  [`ADAPTER-ABDECKUNG.md`](./ADAPTER-ABDECKUNG.md).
- Die **Readiness-Auswertung** behandelt aufgezeichnete Sessions ausdrücklich
  als **Stichprobe**, nicht als lückenlosen Nachweis (siehe
  [`AUDIT-READINESS.md`](./AUDIT-READINESS.md)).
- Organisatorisch lässt sich die Lücke verkleinern, nicht schließen, indem
  AuditWall als fester, überprüfbarer Bestandteil des Agenten-Workflows
  eingeführt wird (Betriebsvereinbarung, Standard-Projektsetup). Das ist eine
  organisatorische Maßnahme, keine technische Garantie.

## 2. Grenze 2: Vertrauensanker

> Tamper-Evidenz schützt eine **bestehende** Kette gegen nachträgliche
> Änderung. Sie schützt **nicht** gegen deren komplette **Neu-Erzeugung**.

Die Hash-Kette macht das nachträgliche Ändern, Kürzen, Einfügen oder Umschreiben
einzelner Zeilen erkennbar: Jeder Folge-Hash bricht (siehe
[`HASH-KETTE.md`](./HASH-KETTE.md) §4). Das ist ihre Stärke, und zugleich der
Rahmen ihrer Aussagekraft.

Der Signierschlüssel liegt **lokal beim Betreiber**, also bei genau der Partei,
deren Agenten-Aktionen aufgezeichnet werden (`private-key.pem`, Dateirechte
`0600`). Wer diesen Schlüssel hält, kann eine Kette nicht nur ändern, sondern
**von Grund auf neu erzeugen und konsistent neu signieren**. Eine so
fabrizierte Akte ist in sich stimmig; die Hash-Kette allein unterscheidet sie
nicht von einer echten. Das folgt daraus, dass Prüfer und Geprüfter hier
zusammenfallen können.

Deshalb gilt: **Eine Akte überzeugt Dritte nur so weit, wie sie den öffentlichen
Schlüssel-Fingerprint früh und auf einem anderen Weg erhalten haben.**

### Den Fingerprint hinterlegen

Der Vertrauensanker ist der **öffentliche** Ed25519-Fingerprint. Damit er trägt,
muss er über einen **zweiten, unabhängigen Kanal** an einen Dritten übermittelt
und dort festgehalten werden (siehe [`TESTLEITFADEN.md`](./TESTLEITFADEN.md),
Test 4; [`RELEASE.md`](./RELEASE.md)). AuditWall kann diesen Schritt nicht
erzwingen:

- **Zeitnah:** Der Fingerprint sollte **früh** hinterlegt werden, am besten
  bei Schlüsselerzeugung, jedenfalls _vor_ den Sessions, deren Belege später
  zählen sollen. Ein erst _nach_ einem strittigen Vorgang „nachgereichter"
  Fingerprint kann ebenso gut der Schlüssel eines neu angelegten Packs sein und
  belegt dann nichts.
- **Unabhängig:** Der Fingerprint darf **nicht** allein im selben Pack liegen,
  das er beglaubigen soll (verlesenes Protokoll, separat kontrollierte Seite,
  Signal/verschlüsselte Mail, persönliche Übergabe).
- **Bei einem Dritten:** Der Anker gewinnt seine Kraft daraus, dass eine
  **andere** Partei ihn hält. Ein nur beim Betreiber selbst verwahrter
  Fingerprint verankert gegenüber Dritten nichts.

Gegen die Person, die den Schlüssel hat, schützt AuditWall also nicht. Änderungen
**innerhalb** einer Kette werden erkennbar, und ein extern hinterlegter Fingerprint
ordnet eine Akte einem Schlüssel zu.

### Was zusätzlich hilft

Mehr Gewicht bekommt eine Akte durch unabhängige Zeugen: Externe Zeitstempel nach
**RFC 3161** oder ein Schlüssel auf **eigener Hardware**. Beides bringt AuditWall nicht
mit. Einordnung in [`THREAT-MODEL.md`](./THREAT-MODEL.md) (4.1) und
[`HASH-KETTE.md`](./HASH-KETTE.md) (Abschnitt 5).

## 3. Was `verify` belegt und was nicht

`auditwall verify` (bzw. `verify --pack`) rechnet die Hash-Kette nach, prüft die
Genesis-Bindung und, bei finalisierten Sessions bzw. Packs, den
Manifest-Anker und die Signatur (Details: [`HASH-KETTE.md`](./HASH-KETTE.md) §4).
Ein GÜLTIG heißt: „Hash-Kette und verankerte Dateien unverändert“. Mehr als in der
folgenden Tabelle folgt daraus **nicht**:

| `verify` **belegt** (bei GÜLTIG)                                                                  | `verify` **belegt nicht**                                                                                            |
| ------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Keine einzelne Zeile wurde nachträglich geändert/eingefügt/gelöscht, ohne dass die Kette bricht   | dass der Lauf **überhaupt** aufgezeichnet wurde (Vollständigkeit, Grenze 1)                                          |
| Die Inhalte passen zu ihren Hashes (Neuberechnung, nicht nur Ketten-Selbstkonsistenz)             | dass **keine** parallele, nicht-aufgezeichnete Aktion stattfand                                                      |
| Die Kette ist per Genesis an **diese** Session-ID gebunden (kein Umhängen zwischen Sessions)      | dass der mitgelieferte Fingerprint dem **behaupteten Absender** gehört (braucht Out-of-Band-Abgleich, Grenze 2)      |
| Bei finalisierten Sessions: keine Suffix-Truncation (Kettenlänge, Datei-Hashes, `session.end`)    | dass die Akte nicht als Ganzes **neu erzeugt und neu signiert** wurde (schlüsselhaltender Betreiber, Grenze 2)       |
| Beim Pack: gültige Ed25519-Signatur gegen den **mitgelieferten** Fingerprint                      | die Echtheit **nicht** chain-/hash-gebundener Angaben im unsignierten Manifest (z. B. `machine_name`, `started_at`)  |
| Beim Pack: jeder nicht vom Manifest verankerte Eintrag ⇒ **fail-closed UNGÜLTIG**                 | Suffix-Truncation **offener** (nicht finalisierter) Sessions (siehe [`HASH-KETTE.md`](./HASH-KETTE.md) §5)           |
| Bricht die Kette, nennt `verify` die **erste Bruchstelle** (Index, Event-ID, deutsche Begründung) | ob der **Agent** mit seiner Cloud sprach (außerhalb von AuditWall, siehe [`KI-TRANSPARENZ.md`](./KI-TRANSPARENZ.md)) |

Kurzfassung: `verify` beantwortet zuverlässig **„ist diese Akte seit ihrer
Erzeugung unverändert und trägt sie eine gültige Signatur?"**. Es beantwortet
**nicht** „ist diese Akte vollständig?" (Grenze 1) und **nicht** „stammt sie
zweifelsfrei von der behaupteten Partei?" (Grenze 2). Das entscheidet
allein der vorab hinterlegte Fingerprint.

## 4. Verweise

- [`THREAT-MODEL.md`](./THREAT-MODEL.md): vollständiges Bedrohungs- und
  Angreifermodell, Grenzen 4.1 bis 4.5, Restrisiko-Übersicht.
- [`HASH-KETTE.md`](./HASH-KETTE.md): Konstruktion, Kanonisierung und der
  genaue Prüfablauf von `verify`; „tamper-evident, nicht tamper-proof".
- [`TESTLEITFADEN.md`](./TESTLEITFADEN.md): Test 4, Fingerprint auf einem anderen Weg
  abgleichen.
- [`AUDIT-READINESS.md`](./AUDIT-READINESS.md): Sessions als Stichprobe, nicht
  als lückenloser Nachweis.
- [`RELEASE.md`](./RELEASE.md): wie der Fingerprint eines Releases veröffentlicht wird.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
