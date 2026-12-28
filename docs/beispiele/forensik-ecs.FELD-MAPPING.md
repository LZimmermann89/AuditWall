# Forensik-/SIEM-Export: Feld-Mapping (ECS)

Dieser Export bildet die Audit-Events auf **Elastic Common Schema (ECS)** ab.
Jede Zeile in `forensik-ecs.jsonl` ist ein eigenständiger JSON-Datensatz (JSONL).

## Integrität

Die Datei `forensik-ecs.hash-manifest.json` enthält einen SHA-256-Hash je Zeile und über die Gesamtdatei.
So kann ein SIEM-Empfänger prüfen, ob die Daten unverändert sind.

## Mapping

| Quelle (Audit-Event) | ECS-Feld | Hinweis |
| --- | --- | --- |
| `time.observed_at` | `@timestamp` | Beobachtungszeitpunkt (ISO-8601 UTC). |
| `event_type` | `event.action` | Normalisierter Ereignistyp (z. B. tool.post). |
| `(abgeleitet)` | `event.category` | ECS-Kategorie je Typ (process, session, iam …). |
| `(abgeleitet)` | `event.kind` | event oder alert (auffällige Regelprüfungen, Ablehnungen). |
| `(abgeleitet)` | `event.outcome` | failure bei Fehler, Sperre und Ablehnung; unknown, solange der Ausgang offen ist. |
| `event_id` | `event.id` | Eindeutige Event-ID (ULID). |
| `(Index)` | `event.sequence` | 0-basierte Reihenfolge in der Session. |
| `time.duration_ms` | `event.duration` | Dauer in Nanosekunden (ms × 1e6). |
| `agent.name/version` | `agent.name / agent.version` | Aufzeichnender Agent. |
| `agent.model` | `labels.model` | Verwendetes KI-Modell. |
| `machine_name` | `host.name` | Pseudonymisierter Maschinenname (kein Klartext). |
| `session.session_id` | `labels.session_id` | Session-Kennung. |
| `tool.name` | `process.title / service.name` | Werkzeug bzw. MCP-Servername (mcp__<server>__…). |
| `tool.input_redacted.command` | `process.command_line` | Redigiertes Shell-Kommando. |
| `tool.input_redacted.file_path` | `file.path` | Redigierter Dateipfad. |
| `risk.*` | `auditwall.risk.*` | Risikostufe/-score/-signale (herstellereigenes Feld). |
| `policy.*` | `auditwall.policy.*` | Aktion der Regelprüfung und ob sie bindend war. |
| `start.*` | `auditwall.start.*` | Anlass des Sitzungsbeginns und die Akte, an die er anschließt. |
| `tool.use_id` | `auditwall.tool_use_id` | Kennung des Werkzeugaufrufs (verbindet Ereignisse). |
| `explanation.summary` | `message` | Menschenlesbare Kurzbeschreibung. |

## Andere Formate

CEF (Common Event Format) und OTel-Spans erzeugt AuditWall nicht. Die Felder der Tabelle oben kannst du in deinem SIEM auf CEF-Schlüssel oder OTel-Attribute abbilden.

---

_Dieser Export wurde lokal erstellt. Es wurden keine Daten übertragen._
