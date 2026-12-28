# Akten in SIEM und GRC übernehmen

AuditWall ist ein **lokales Werkzeug**: kein Server, kein Account, keine Cloud, keine
Telemetrie (prüfbar per [Netzwerk-Selbsttest](./NETZWERK-SELBSTTEST.md)). Einen zentralen
Dienst, der die Sessions vieler Rechner über das Netz zusammenführt, gibt es nicht.

Dieses Dokument zeigt, wie du Akten in Systeme übernimmst, die deine Organisation schon
betreibt: ein **SIEM** (Suche, Alarme) oder eine **GRC-Plattform** (Governance, Risk &
Compliance).

> Für eine einfache Team-Übersicht genügt ein gemeinsamer Ordner mit `auditwall push`
> und `auditwall team`, siehe [`TEAM-AGGREGATION.md`](./TEAM-AGGREGATION.md).
>
> Bevor du Akten von Beschäftigten zentral auswertest, lies
> [`DATENSCHUTZ.md`](./DATENSCHUTZ.md), Abschnitt 5.

```text
   Arbeitsplatz A ─┐   forensik-ecs.jsonl (+ Hash-Manifest)
   Arbeitsplatz B ─┼─▶  ────────────────────────────────▶  SIEM (Elastic / Graylog)
   Arbeitsplatz C ─┘        On-Prem möglich, kein Account       Suche · Korrelation · Alarm

   Arbeitsplatz A ─┐   auditwall-audit-pack.zip (Ed25519-signiert)
   Arbeitsplatz B ─┼─▶  ────────────────────────────────▶  GRC-Plattform
   Arbeitsplatz C ─┘        als Anhang, Fingerprint             Nachweis zu Controls
                            über zweiten Kanal abgeglichen
```

AuditWall ist **tamper-evident, nicht tamper-proof** (siehe
[`THREAT-MODEL.md`](./THREAT-MODEL.md) und [`HASH-KETTE.md`](./HASH-KETTE.md)). Daran
ändert die Übernahme in ein anderes System nichts.

---

## Teil A: ECS-JSONL nach Graylog oder Elastic

### A.1 Was der Export liefert

Der SIEM-Export entsteht lokal beim Export einer Session:

```bash
auditwall export <session> --siem
```

Er schreibt drei Dateien (siehe auch das
[Beispiel](./beispiele/forensik-ecs.jsonl)):

| Datei                             | Inhalt                                                        |
| --------------------------------- | ------------------------------------------------------------- |
| `forensik-ecs.jsonl`              | Ein Datensatz je Event, Felder nach **Elastic Common Schema** |
| `forensik-ecs.hash-manifest.json` | SHA-256 je Zeile **und** über die Gesamtdatei                 |
| `forensik-ecs.FELD-MAPPING.md`    | Feld-Mapping Audit-Event → ECS (deutsch)                      |

Jede Zeile ist eigenständiges JSON (JSONL) und trägt bereits ECS-Felder wie
`@timestamp`, `event.action`, `event.category`, `agent.name`, `host.name`,
`process.command_line`, `file.path` und das eigene Feld
`auditwall.risk.*`. Alle Werte werden über `JSON.stringify` serialisiert,
ein Kommando kann also kein fremdes ECS-Feld unterschieben.

### A.2 Vor dem Laden prüfen

Mit dem Hash-Manifest prüfst du, ob die Datei unverändert ist:

```bash
# Gesamt-Hash der Datei bilden …
shasum -a 256 forensik-ecs.jsonl        # Linux: sha256sum forensik-ecs.jsonl
# … und mit "file_sha256" aus forensik-ecs.hash-manifest.json vergleichen.
```

Der Wert muss dem `file_sha256` im Manifest entsprechen. Einzelne Zeilen
prüfst du über die `lines`-Liste (`{ n, sha256 }`, 1-basiert) im Manifest.

> Das Manifest zeigt nur, dass die **Exportdatei unterwegs nicht verändert wurde**. Ob
> die Session selbst unverändert ist, prüfst du über die Hash-Kette oder das signierte
> Audit-Pack (Teil B).

### A.3 Elastic: ohne zusätzlichen Agenten (Bulk-API)

Weil die Zeilen schon ECS-Felder tragen, genügt die `_bulk`-API deines
Elasticsearch:

```bash
# 1) JSONL -> _bulk-Format: vor jede Datenzeile eine Index-Action setzen
awk 'NF { print "{\"index\":{\"_index\":\"auditwall-audit\"}}"; print }' \
  forensik-ecs.jsonl > bulk.ndjson

# 2) In das eigene Elastic laden (Beispiel-Host, bitte anpassen)
curl -s -H 'Content-Type: application/x-ndjson' \
  --data-binary @bulk.ndjson \
  'https://elastic.example.internal:9200/_bulk?pretty'
```

`@timestamp` ist bereits gesetzt; die Datensätze sind in Kibana ohne
Ingest-Pipeline durchsuchbar. Ein Index-Template auf das Muster
`auditwall-audit-*` genügt für die Zeit-Rollierung.

### A.4 Elastic/Graylog: viele Arbeitsplätze (Filebeat)

Für viele Arbeitsplätze sammelt **Filebeat** die Exporte ein und liefert sie an
Elasticsearch **oder** an einen Graylog-**Beats-Input**:

```yaml
# filebeat.yml (Auszug)
filebeat.inputs:
  - type: filestream
    id: auditwall-audit
    paths:
      - /pfad/zu/exports/**/forensik-ecs.jsonl
    parsers:
      - ndjson:
          target: '' # ECS-Felder auf Wurzelebene übernehmen
          overwrite_keys: true # agent.*/host.* von AuditWall haben Vorrang
          add_error_key: true

# Variante Elastic:
output.elasticsearch:
  hosts: ['https://elastic.example.internal:9200']
  index: 'auditwall-audit-%{+yyyy.MM.dd}'

# Variante Graylog (Beats-Input, z. B. Port 5044), dann oben auskommentieren:
# output.logstash:
#   hosts: ['graylog.example.internal:5044']
```

> Filebeat setzt selbst ein `agent`-Objekt. Mit `overwrite_keys: true` haben die Felder
> von AuditWall Vorrang, sonst kann es zu Kollisionen kommen. Für Graylog-Inputs
> ohne Beats (reiner Text) wird stattdessen ein **JSON-Extraktor** auf das
> `message`-Feld gelegt, da jede Zeile ein vollständiges JSON-Dokument ist.
> (**GELF** erwartet andere Felder, `version`/`host`/`short_message`. Dafür müsstest du
> die Felder umbenennen.)

### A.5 Mehrere Arbeitsplätze auswerten

Diese Felder stehen in jedem Datensatz und verbinden die Exporte:

| ECS-Feld               | Bedeutung / Aggregation                                                           |
| ---------------------- | --------------------------------------------------------------------------------- |
| `host.name`            | **pseudonymisierter** Maschinenname (SHA-256-Präfix)                              |
| `labels.session_id`    | Session-Kennung, bündelt Events einer Sitzung                                     |
| `agent.name`           | genutzter Agent (z. B. `claude-code`)                                             |
| `event.action`         | Ereignistyp (`tool.post`, `approval.blocked`, …)                                  |
| `event.outcome`        | `failure` bei Fehler, Sperre, Ablehnung; `unknown`, solange der Ausgang offen ist |
| `auditwall.policy.*`   | Aktion der Regelprüfung und ob der Agent daran gebunden war                       |
| `auditwall.start.*`    | Anlass des Sitzungsbeginns und bei Folgeakten der Verweis auf die frühere Akte    |
| `auditwall.risk.level` | Risikostufe, Basis für Alarme/Dashboards                                          |
| `event.kind = alert`   | auffällige Regelprüfungen und Ablehnungen                                         |

Damit lassen sich z. B. riskante Aktionen je Maschine und Woche zählen oder ein Alarm auf
`event.kind: alert` einrichten. `host.name` ist ein Hashwert des Hostnamens. Wer die
Hostnamen kennt, kann ihn zuordnen, es bleiben also personenbeziehbare Daten (siehe
[`DATENSCHUTZ.md`](./DATENSCHUTZ.md)).

---

## Teil B: das signierte Audit-Pack als Anhang in der GRC-Plattform

### B.1 Was das Pack liefert

Das Audit-Pack (`auditwall-audit-pack.zip`) enthält u. a.
`manifest.json`, die Ed25519-Signatur `manifest.sig`, `events.jsonl`,
`hash-chain.jsonl`, `redactions.jsonl`, `policy-decisions.jsonl`, den signierten
Beleg-Baum `evidence/` und die Empfänger-Anleitung `README_AUDIT_PACK.md`. Es
lässt sich auf einem anderen Rechner prüfen:

```bash
auditwall verify --pack auditwall-audit-pack.zip
```

`verify --pack` rechnet die Hash-Kette nach, prüft die Signatur gegen den
mitgelieferten Fingerprint und lehnt jeden nicht verankerten Pack-Eintrag ab.
Gleich den Fingerprint **über einen zweiten Kanal** mit der Quelle ab.

### B.2 Was es ergänzt

GRC-Plattformen verwalten Controls, Risiken, Richtlinien und deren Nachweise. Viele
davon sind Selbstauskünfte wie Fragebögen oder hochgeladene Richtlinien. Ein Audit-Pack
ergänzt sie um ein maschinell erzeugtes Protokoll dessen, was ein Agent beobachtbar getan
hat. Die Zuordnung zu Controls bleibt Sache der Plattform und der Menschen, die sie
pflegen.

### B.3 So hängst du das Pack an

Eine Schnittstelle zu einer GRC-Plattform gibt es **nicht**, das Pack wird von Hand
hochgeladen:

1. Die Session muss abgeschlossen sein. Exportier sie mit `auditwall export <session>`.
2. Führ `auditwall verify --pack …` aus und speicher die Ausgabe
   (siehe [Beispiel](./beispiele/verify.txt)) als Text.
3. Hinterleg am passenden Control die `.zip`, den abgeglichenen **Fingerprint** und die
   Ausgabe von `verify`.

### B.4 Bezug zur KI-Verordnung

Wo sich die Protokolle mit **Art. 12 (Aufzeichnungspflichten)** berühren und wo nicht,
steht in [`EU-AI-ACT-ART12.md`](./EU-AI-ACT-ART12.md). AuditWall bescheinigt keine
Konformität.

---

## Grenzen

- **Nicht eingebaut** sind ein zentraler Server, eine automatische Einsammlung und
  Schnittstellen zu SIEM- oder GRC-Plattformen.
- **Bei dir liegen** das Verteilen eines Collectors oder einer gemeinsamen Ablage, die
  Aufbewahrungsfristen und die Zuordnung zu Controls.
- **Der ECS-Export ist eine Kopie.** Für die Prüfung auf Änderungen zählen Hash-Kette und
  signiertes Pack.
- **CEF und OpenTelemetry** werden nicht unterstützt.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
