# Beleg-Ansicht (Beispiel)

> Beispielhafte Detailansicht eines einzelnen Ereignisses, wie die AuditWall-Desktop-App sie zeigt. Erzeugt aus echten Belegen durch `scripts/demo-session.mjs`.

| Feld | Wert |
| --- | --- |
| Ereignistyp | `tool.post` |
| Zeitpunkt (UTC) | 2026-05-04T09:00:12.000Z |
| Dauer | 132 ms |
| Tool | Bash |
| Kommando (redigiert) | `rm -rf build/` |
| Exit-Code | 0 |
| Risiko | mittel (Score 55) |
| Risiko-Signale | destruktives-kommando:rm-rf |

## Erklärung (deterministisch, regelbasiert)

Die KI hat einen Löschbefehl ausgeführt („rm -rf build/“). Laut Tool-Beschreibung: „Build-Ordner leeren“. Der Befehl endete erfolgreich (Exit-Code 0). Dauer laut Zeitmessung: 132 ms.

**Belegquellen:** tool_input.command, tool_input.description, exit_code, duration_ms

## Integrität (Hash-Kette)

> Hinweis: `event_id` (ULID) und die daraus folgenden Hashes tragen
> einen Zufallsanteil und variieren pro Lauf.

| Feld | Wert |
| --- | --- |
| event_id | `evt_01KQS3EVB0GGK8J9VCSP7YFTQH` |
| event_hash | `sha256:f38e5dc606fa91e5f19462b0974909628c3eddddbd38523b2055705edca206fe` |
| prev_event_hash | `sha256:c745737244c0d8d47736f7445b06941521e29c81a530297916ffef8e75161e24` |

---

_Erstellt lokal durch AuditWall. Es wurden keine Daten übertragen. Die Akte zeigt beobachtbare Handlungen. Die internen Gedanken des Modells zeigt sie nicht._
