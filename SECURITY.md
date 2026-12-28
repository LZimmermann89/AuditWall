# Sicherheitsrichtlinie (Security Policy)

## Schwachstelle melden

Bitte melde Sicherheitslücken **nicht** über öffentliche Issues.

Nutze stattdessen das **GitHub Private Vulnerability Reporting** des Repositories:

1. Öffne `https://github.com/LZimmermann89/AuditWall/security/advisories`
2. Wähle „Report a vulnerability“ und beschreibe das Problem so konkret wie möglich (betroffene Version oder Commit, Schritte zum Nachstellen, erwartetes und tatsächliches Verhalten, mögliche Auswirkung).

Ohne GitHub-Konto erreichst du den Maintainer per E-Mail: **info@der-ki-auditor.de**.

Die Meldung geht vertraulich an den Maintainer (Lars Zimmermann). Bitte veröffentliche Details erst, wenn eine Behebung verfügbar ist oder ihr gemeinsam einen Termin abgestimmt habt.

## Reaktionszeiten

AuditWall ist ein kostenloses Projekt. Es gibt **keine garantierten Reaktions- oder Behebungszeiten**. Sicherheitsmeldungen haben Vorrang vor allen anderen Themen.

## Was ist hier eine Schwachstelle?

AuditWall läuft rein lokal, ohne Server, ohne offenen Port und ohne eigene Netzwerkkommunikation. Relevante Schwachstellen sind insbesondere:

- **Daten verlassen den Rechner:** jeder Codepfad, der Daten an externe Adressen sendet, einen Port öffnet oder unaufgefordert Netzwerkverbindungen aufbaut
- **Fehler in der Beweiskette:** Änderungen an `events.jsonl`, `hash-chain.jsonl` oder `manifest.json`, die `auditwall verify` **nicht** erkennt, sowie Schwächen in Hash-Kette, Kanonisierung oder Prüfung der Ed25519-Signatur
- **Lücken in der Redaktion:** Geheimnisse (API-Schlüssel, private Schlüssel, Passwörter), die trotz aktivem Redaktionsmodus im Klartext gespeichert oder exportiert werden
- **Lokale Rechte und Pfade:** Path Traversal aus dem Audit-Ordner heraus, unsichere Dateirechte auf Akten und privaten Schlüsseln, Command Injection über Hook-Eingaben
- **Desktop-App:** Schwächen der IPC-Schnittstelle, Umgehung von Context Isolation, Sandbox, CSP oder Pfadprüfung
- **Lieferkette:** bösartige oder kompromittierte Abhängigkeiten, unerwartete Postinstall-Effekte

**Außerhalb des Rahmens:**

- Angriffe, die volle Admin- oder Root-Rechte auf demselben Rechner voraussetzen (siehe Grundsätze unten)
- Verhalten der KI-Agenten selbst und deren Cloud-Kommunikation. AuditWall protokolliert Handlungen des Agenten und hat keinen Einfluss auf dessen Infrastruktur
- Social Engineering, physischer Zugriff, Denial of Service gegen die eigene lokale Installation

## Grundsätze

- **Kein Server, kein offener Port:** AuditWall öffnet keinen Netzwerk-Port. Die Desktop-App liest per IPC direkt aus dem lokalen Audit-Ordner.
- **Keine Telemetrie:** Es werden keine Nutzungsdaten, Absturzberichte oder sonstigen Daten übertragen. Prüfen lässt sich das mit dem CI-Guard (`scripts/assert-no-paid-gates.mjs`) und dem Netzwerk-Selbsttest.
- **Erkennbar, aber nicht verhinderbar (tamper-evident):** Append-only Ereignisprotokoll, Hash-Kette und Ed25519-Signatur machen nachträgliche Änderungen **erkennbar**. Wer den Rechner als Administrator beherrscht, kann Programm, Protokolle, Uhrzeit und Schlüssel verändern. Dagegen schützt kein rein lokales Werkzeug.

## Bedrohungsmodell

Was AuditWall schützt und was nicht, steht ausführlich in [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md), zusammen mit der Härtungs-Checkliste der Desktop-App und dem CSP-Nachweis. Wie du selbst baust und Hashes vergleichst, steht in [`docs/REPRODUZIERBARKEIT.md`](docs/REPRODUZIERBARKEIT.md), der Umgang mit Abhängigkeiten und Updates in [`docs/ABHAENGIGKEITEN-UND-UPDATES.md`](docs/ABHAENGIGKEITEN-UND-UPDATES.md).

---

Dokumentation: CC BY 4.0
