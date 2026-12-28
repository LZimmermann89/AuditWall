# Governance

## Maintainer

AuditWall wird von **Lars Zimmermann** als alleinigem Maintainer entwickelt und gepflegt. Der Maintainer trägt die Verantwortung für Code, Releases, Sicherheit und die Einhaltung der Projektprinzipien.

## Entscheidungsweg

- **Der Maintainer entscheidet.** Es gibt kein Komitee und keinen formalen Abstimmungsprozess.
- **Rückmeldungen sind willkommen**, am besten über GitHub Issues (Fehler, Vorschläge, Fragen). Sie werden gelesen und fließen in Entscheidungen ein. Ein Anspruch auf Umsetzung entsteht dadurch nicht.
- Pull Requests werden vom Maintainer geprüft und angenommen oder abgelehnt (siehe [CONTRIBUTING.md](CONTRIBUTING.md)).
- Es gibt keine garantierten Reaktionszeiten (siehe [SECURITY.md](SECURITY.md) und [CONTRIBUTING.md](CONTRIBUTING.md)).

## Feste Prinzipien

**AuditWall bleibt dauerhaft kostenlos.** Das vollständige Versprechen steht in [FREE_FOREVER.md](FREE_FOREVER.md): keine Lizenzschlüssel, kein Account, keine Seat-Zählung, keine Telemetrie, keine Cloud-Pflicht, keine Feature-Gates, keine künstlichen Limits.

Ebenso fest sind die technischen Grundsätze:

1. Kein Server, kein offener Port, keine Telemetrie
2. Ordner als Datenbank: Die Dateien sind die Wahrheit, ein Index ist nur ein Zwischenspeicher, der sich neu aufbauen lässt
3. Änderungen an einer Akte werden erkennbar (tamper-evident), verhindert werden sie nicht. Diese Grenze wird offen genannt
4. Keine falschen Versprechen, etwa „Gedanken der KI“ oder „macht Agenten offline“
5. Geheimnisse werden vor dem Speichern unkenntlich gemacht
6. Lizenz: Apache-2.0 für Code, CC BY 4.0 für Dokumentation

Name und Logo gehören zum Projekt. Die Lizenz erteilt daran keine Rechte (Apache-2.0, Abschnitt 6), siehe [TRADEMARKS.md](TRADEMARKS.md).

## Änderungen an den Prinzipien

Die Prinzipien stehen nicht zur Diskussion. Issues und Pull Requests, die sie aufweichen (zum Beispiel Telemetrie, bezahlte Zusatzfunktionen, Account-Zwang oder Cloud-Abhängigkeiten), werden abgelehnt. Der CI-Guard `scripts/assert-no-paid-gates.mjs` lässt Builds mit entsprechenden Code-Mustern fehlschlagen.

Alles andere (Funktionen, Architektur, Reihenfolge, Dokumentation) kann sich weiterentwickeln.

---

Dokumentation: CC BY 4.0
