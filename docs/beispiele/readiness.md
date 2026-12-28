# Audit-Readiness-Report: Workspace „default“

_Berichtszeitpunkt: 2026-05-04 09:00:30 UTC_

## Überblick

- Auditierte Sessions: **1** (davon mit gültigem Manifest: 1)
- Genutzte Agenten: `claude-code 1.2.3`
- Auffällige Aktionen: **1** (davon gesperrt oder abgelehnt: 0)
- Secret-Funde / Redaktionen: **1**
- Im strengeren Modus blockierbare Aktionen: **0**

## Auffällige Aktionen

| Stufe | Aktion/Signal | Anzahl |
| --- | --- | --- |
| mittel | destruktives-kommando:rm-rf | 1 |

## Secret-Funde / Redaktionen

| Muster | Anzahl |
| --- | --- |
| aws-access-key-id | 1 |

## Riskante MCP-Server

_Keine MCP-Server-Nutzung aufgezeichnet._

## Repos ohne KI-Regeln

_Keine Repos ohne KI-Regeln festgestellt._

_Nicht prüfbar (Arbeitsverzeichnis nicht zugänglich):_
- `/home/dev/projekt-shop`

## Fehlende Policies

- Session „2026-05-04T09-00-00Z-claude-code-demo-202“: auffällige Aktionen ohne aufgezeichnete Policy-Auswertung.
- Über alle Sessions wurden keine Policy-Entscheidungen aufgezeichnet. Ist eine Policy/Regelmenge aktiv?

## Fehlende Audit-Nachweise

_Keine fehlenden Nachweise: alle Sessions vollständig und unverändert._

---

Dieser Report wurde lokal erstellt. Es wurden keine Daten übertragen.
Soll daraus ein formaler Auditbericht werden, gib das Exportpaket selbst an dein Audit-Team weiter.
