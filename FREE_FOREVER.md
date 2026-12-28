# Free Forever / Dauerhaft kostenlos

AuditWall ist und bleibt vollständig kostenlos: für Einzelpersonen, Unternehmen, Behörden, Bildungseinrichtungen, Auditoren, Beratungen, Agenturen, Open-Source-Projekte und kommerzielle Nutzung.

Konkret bedeutet das:

- Keine Lizenzschlüssel
- Keine Seat-Zählung und keine Seat-Limits
- Kein Account und kein Login
- Keine Cloud-Pflicht
- Keine Telemetrie
- Keine kostenpflichtigen Feature-Gates
- Keine künstlichen Limits (Repos, Sitzungen, Nutzer, Exporte, Policies)
- Keine „Enterprise-only“-Funktionen
- Keine Kaufaufforderungen, keine Testphasen, keine versteckten Bezahlschranken

Das lässt sich nachprüfen: Das Skript [`scripts/assert-no-paid-gates.mjs`](scripts/assert-no-paid-gates.mjs) durchsucht den Code bei jedem CI-Lauf nach typischen Mustern für Lizenzschlüssel, Account- und Login-Pfade, Telemetrie, Analytics, Feature-Flags nach Tarif, Seat-Zählung, Nutzungslimits, Testphasen und externe Adressen. Ein Treffer lässt den Build fehlschlagen. Das Skript arbeitet mit Suchmustern und ersetzt keine Durchsicht des Codes.

---

## The Pledge (English)

```text
AuditWall is free forever.

You may use it personally, commercially, internally, in audits, in companies,
in public-sector environments, in consulting engagements, and in CI/CD.
There are no paid tiers, no license keys, no seat limits, no telemetry, and no
cloud dependency.
```

## Das Versprechen (Deutsch)

```text
AuditWall bleibt dauerhaft kostenlos.

Du darfst AuditWall privat, kommerziell, intern, in Unternehmen, Behörden,
Beratungen, Audits und CI/CD einsetzen. Es gibt keine bezahlten Stufen,
keine Lizenzschlüssel, keine Seat-Limits, keine Telemetrie und keinen Cloud-Zwang.
```

---

## Was trotzdem Geld kostet / What still costs money

Kosten entstehen außerhalb von AuditWall: für die Agenten und ihre Modelle (z. B. Claude oder Codex) und für deine eigene Hardware.

Costs arise outside of AuditWall: for the agents and their models (e.g. Claude or Codex) and for your own hardware.
