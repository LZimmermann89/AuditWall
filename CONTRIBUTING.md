# Mitwirken (Contributing)

Danke für dein Interesse an AuditWall. Willkommen sind Fehlerberichte, Verbesserungen an der Dokumentation, Tests und Code.

## Hilfe und Umgang

- AuditWall ist ein kostenloses Projekt. Es gibt **keine garantierten Reaktionszeiten**, weder für Issues noch für Pull Requests.
- Bei Problemen helfen zuerst `auditwall doctor`, die Dokumentation in `docs/` und bestehende Issues.
- Sicherheitslücken bitte **nicht** öffentlich melden, sondern gemäß [SECURITY.md](SECURITY.md).
- Umgangston: sachlich und respektvoll.

## Vor dem ersten Pull Request

Die Projektprinzipien stehen fest (siehe [GOVERNANCE.md](GOVERNANCE.md) und [FREE_FOREVER.md](FREE_FOREVER.md)). **Pull Requests, die Telemetrie, Analytics, Account- oder Login-Zwang, Lizenzschlüssel, Bezahlschranken, Feature-Gates, Nutzungslimits, Cloud-Zwang oder offene Ports einführen, werden abgelehnt**, unabhängig von ihrer technischen Qualität. Der CI-Guard `scripts/assert-no-paid-gates.mjs` lässt solche Änderungen zusätzlich fehlschlagen.

Abgelehnt werden auch Beiträge mit falschen Versprechen in Dokumentation oder Oberfläche, zum Beispiel „manipulationssicher“ oder „zeigt die Gedanken der KI“. Passend sind „beobachtbare, belegbare Handlungen“ und „tamper-evident“.

## Ablauf eines Pull Requests

1. **Vorher abstimmen:** Eröffne für größere Änderungen zuerst ein Issue. Das spart beiden Seiten Arbeit.
2. **Branch und PR:** Fork oder Feature-Branch, dann Pull Request gegen `main` mit klarer Beschreibung (Was? Warum? Wie getestet?).
3. **CI muss grün sein:** Lint, Formatierung, Typecheck, Tests, `assert-no-paid-gates`, Build. Lokal deckt `npm run verify` alles außer dem Build ab.
4. **Tests:** Neue Funktionen brauchen Tests. Für Hash-Kette, Redaktion, Policy und Verify gilt: keine ungetesteten Pfade.
5. **Neue Abhängigkeiten nur mit Begründung:** Jede wird auf Lizenz (Apache-2.0-kompatibel), Größe, Postinstall-Verhalten und Herkunft geprüft.
6. **Prüfung und Entscheidung** liegen beim Maintainer (siehe [GOVERNANCE.md](GOVERNANCE.md)).

## Konventionen

- **Commits:** [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `chore:`, …)
- **Code:** TypeScript im `strict`-Modus, ESM (`"type": "module"`), Node.js ≥ 24; Formatierung per Prettier, Linting per ESLint (Konfiguration im Repo)
- **Dokumentation:** auf Deutsch, das Versprechen in [FREE_FOREVER.md](FREE_FOREVER.md) zusätzlich auf Englisch. Beiträge zur Dokumentation stehen unter CC BY 4.0 (siehe `docs/LICENSE`)
- **Editor:** `.editorconfig` beachten (UTF-8, LF, 2 Spaces)

## Lizenz deiner Beiträge

Mit dem Einreichen eines Beitrags erklärst du dich einverstanden, dass Code-Beiträge unter Apache-2.0 und Doku-Beiträge unter CC BY 4.0 veröffentlicht werden (inbound = outbound, vgl. Apache-2.0, Abschnitt 5).

---

Dokumentation: CC BY 4.0
