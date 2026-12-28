# Selbst prüfen: Leitfaden für ein unabhängiges Review

Dieses Dokument bündelt, was du brauchst, um die wichtigsten Zusagen von AuditWall
**selbst nachzuvollziehen**, offline und ohne dem Projekt vertrauen zu müssen.

> AuditWall ist ein junges Projekt. Ein unabhängiges Review durch Dritte liegt bisher
> nicht vor. Rückmeldungen sind willkommen.

Alle Befehle laufen **lokal und offline** (Netzwerk kann getrennt sein).
Voraussetzung: Node ≥ 24, `npm ci`, `npm run build`.

---

## 1. Was zu bestätigen ist

| #   | Versprechen                                                                               | Wie es belegt wird                                            |
| --- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| P1  | **Tamper-Evidenz:** jede nachträgliche Änderung an einer Akte bricht die Hash-Kette       | `npm run demo:tamper`                                         |
| P2  | **Autarke Verifikation:** `verify` rechnet Kette + verankerte Datei-Hashes ohne Netz nach | `auditwall verify <session>`, `auditwall verify --pack <zip>` |
| P3  | **Signatur:** das Audit-Pack ist Ed25519-signiert; Manipulation ⇒ ungültig                | `verify --pack` gegen ein manipuliertes Pack                  |
| P4  | **Kein Netz / kein Port:** der Recorder kontaktiert nichts                                | `npm run app:test:runtime`, `auditwall selftest`              |
| P5  | **Pfad-Containment:** Schreib-/Lesezugriffe bleiben im Audit-/Workspace-Ordner            | Code-Review + `packages/*/src/**` Tests                       |
| P6  | **Redaktion:** Secrets werden vor dem Speichern unkenntlich gemacht                       | `packages/redactor` Tests + Live-Beleg in einer Session       |
| P7  | **Kostenlos:** kein Bezahl-Gate, kein Telemetrie-/Analytics-Endpunkt                      | `node scripts/assert-no-paid-gates.mjs`                       |

Die **Grenzen** dieser Zusagen stehen in [`BEWEISGRENZEN.md`](./BEWEISGRENZEN.md)
und im [`THREAT-MODEL.md`](./THREAT-MODEL.md). Lies sie bitte mit.

---

## 2. Belege, je ein Befehl

```bash
# P1/P2/P3: Tamper-Evidenz + verify + Signatur, in einem Durchlauf:
npm run demo:tamper
#   erwartet: unveränderte Session GÜLTIG; drei Manipulationen
#   (Event-Feld / Event-Zeile / Evidenz-Diff) je UNGÜLTIG.

# P2 (verpackte App): Aufzeichnung aus dem AuditWall-Bundle heraus:
npm run verify:packaged-hook

# P4: Kein-Port-Laufzeitnachweis (echter Prozessbaum, 0 Inet-Sockets):
npm run app:test:runtime
# und der eingebaute Selbsttest:
node packages/cli/dist/bin.js selftest

# P4 (ohne Oberfläche): aufzeichnen und mit verify prüfen:
npm run verify:headless

# P7: Free-Forever-Guard:
node scripts/assert-no-paid-gates.mjs

# Alle Prüfungen (Lint, Typen, Tests, Guard):
npm run verify
```

Die Belege zu P1 bis P4 schreiben nur in temporäre Ordner. `app:test:runtime` öffnet die
Desktop-App für einige Sekunden.

---

## 3. Wo der prüfrelevante Code liegt

| Bereich                                                                                      | Ort                                                                               |
| -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Hash-Kette + Session-Store (append-only, `manifest.files`)                                   | `packages/audit-store/src/store.ts`                                               |
| Kanonische Bytes + Ed25519-Signatur/Verifikation                                             | `packages/audit-store/src/` (Signing), `packages/export-pack/src/verify-pack.ts`  |
| `verify` (Kette nachrechnen) / `verify --pack` (fail-closed bei nicht verankerten Einträgen) | `packages/cli/src/commands/verify*.ts`, `packages/export-pack/src/verify-pack.ts` |
| Pfad-Containment (lstat/O_NOFOLLOW, realpath)                                                | `src/main/path-guard.ts`, `packages/audit-store/src/`                             |
| Redaktion (Secret-Muster, Pfad-Segment-Heuristik)                                            | `packages/redactor/src/`                                                          |
| Policy-Engine (Bash-Klassifizierer, block/ask)                                               | `packages/policy-engine/src/`                                                     |
| Kein-Netz-Nachweis                                                                           | `scripts/app-runtime-noport.mjs`, `packages/cli/src/commands/selftest.ts`         |
| Bedrohungsmodell                                                                             | [`THREAT-MODEL.md`](./THREAT-MODEL.md), [`HASH-KETTE.md`](./HASH-KETTE.md)        |

---

## 4. Angriffe, die die Tests bereits nachstellen

Unter anderem: Kürzung/Downgrade/Session-ID-Swap der Kette, eingeschleuste
`evidence/`-Datei, manipuliertes `manifest`/`manifest.sig`, `..`-/absolute
Pfad-Ausbrüche, Loopback-Ausnahme im Socket-Check, Wrapper-Umgehung der
Bash-Policy (sudo/env/timeout/Brace-Expansion). Nimm sie als Ausgangspunkt und ergänze
**eigene** Manipulationen.

---

## 5. Was offen bleibt

- **Vollständigkeit:** Ein lokaler Rekorder sieht nur, was an ihm vorbeiläuft (siehe
  [`BEWEISGRENZEN.md`](./BEWEISGRENZEN.md), Grenze 1).
- **Vertrauensanker:** Der Signierschlüssel liegt lokal. Was die Signatur Dritten
  sagt, hängt am vorab hinterlegten Fingerprint (Grenze 2).
- **Windows und Linux:** Die Desktop-App ist dort nicht erprobt (siehe
  [`PAKETIERUNG-CROSS-PLATFORM.md`](./PAKETIERUNG-CROSS-PLATFORM.md)).

Nenn in Rückmeldungen am besten die Nummer (P1 bis P7) und die Datei aus Abschnitt 3.
Sicherheitslücken bitte nach [`SECURITY.md`](../SECURITY.md) melden.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
