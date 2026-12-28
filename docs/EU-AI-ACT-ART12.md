# KI-Verordnung, Artikel 12: was AuditWall beiträgt und was nicht

AuditWall zeichnet auf, was ein KI-Coding-Agent beobachtbar getan hat. Diese
Aufzeichnungen berühren inhaltlich das, was die **KI-Verordnung (Verordnung
(EU) 2024/1689, „AI Act")** in **Artikel 12 (Aufzeichnungspflichten /
Protokollierung)** für Hochrisiko-KI-Systeme verlangt. Dieses Dokument zeigt,
welche Teile sich berühren und welche **nicht** abgedeckt sind. Die KI-Verordnung
schreibt kein bestimmtes Werkzeug vor, auch dieses nicht.

> **Wichtiger Hinweis: keine Rechtsberatung.** Dieses Dokument ist eine
> **technische** Handreichung. Es ist **keine Rechtsberatung** und keine
> verbindliche Auslegung der KI-Verordnung. Ob ein konkretes System überhaupt
> als Hochrisiko-KI-System gilt, welche Pflichten daraus folgen und ob sie
> erfüllt sind, ist eine **rechtliche Bewertung**, die eine qualifizierte
> **Juristin oder ein qualifizierter Jurist** (idealerweise mit
> KI-Verordnungs-Bezug) im konkreten Einsatzkontext vornehmen muss. AuditWall
> ist ein **technischer Nachweis-Baustein**, **keine Compliance-Garantie** und kein
> Konformitätsnachweis.

## 1. Die juristische Vorfrage: Ist das überhaupt ein Hochrisiko-System?

Artikel 12 gilt für **Hochrisiko-KI-Systeme** im Sinne der KI-Verordnung (vgl.
Art. 6 i. V. m. Anhang III). Ob ein KI-Coding-Agent in einem bestimmten Einsatz
darunterfällt, ist eine rechtliche Einstufung des jeweiligen Systems und
seiner Zweckbestimmung. Weder AuditWall noch dieses Dokument entscheidet das.

Artikel 12 gilt für Systeme nach Anhang III ab dem 2. Dezember 2027 und für Systeme nach
Anhang I ab dem 2. August 2028 (Art. 113 in der Fassung der Verordnung (EU) 2026/1744).

AuditWall lässt sich auch ganz ohne eine solche Pflicht nutzen. Das Folgende beschreibt
nur: _Falls_ eine Aufzeichnungspflicht nach Art. 12 einschlägig ist, welchen Teil kann
ein Audit-Pack beitragen? Erfüllt ist die Pflicht damit nicht.

## 2. Was Artikel 12 (sinngemäß) verlangt

Artikel 12 der KI-Verordnung fordert für Hochrisiko-KI-Systeme im Kern:

- **Art. 12 Abs. 1:** Das System muss die **automatische Aufzeichnung von
  Ereignissen (Protokolle/Logs)** über seine Lebensdauer technisch ermöglichen.
- **Art. 12 Abs. 2:** Die Protokollierung soll ein zweckangemessenes Maß an
  **Nachverfolgbarkeit** sicherstellen und Ereignisse erfassen, die relevant
  sind für
  - (a) das Erkennen von Situationen, die zu einem **Risiko** (i. S. v.
    Art. 79 Abs. 1) oder zu einer **wesentlichen Änderung** führen können,
  - (b) die Erleichterung der **Beobachtung nach dem Inverkehrbringen**
    (Post-Market-Monitoring, Art. 72),
  - (c) die **Überwachung des Betriebs** (i. V. m. Art. 26 Abs. 5).
- **Art. 12 Abs. 3:** Für bestimmte biometrische Hochrisiko-Systeme (Anhang III
  Nr. 1) gelten **zusätzliche Mindestangaben** (Nutzungszeitraum,
  Referenzdatenbank, Treffer-Eingabedaten, beteiligte natürliche Personen).

Verwandt und für die Praxis wichtig: **Art. 19** (Aufbewahrung der vom System
automatisch erzeugten Protokolle durch den Anbieter) und **Art. 26 Abs. 6**
(der **Betreiber** bewahrt die automatisch erzeugten Protokolle auf, soweit sie
seiner Kontrolle unterliegen, mindestens sechs Monate, sofern nicht anders
vorgesehen).

> Diese Zusammenfassung ist knapp und sinngemäß. Maßgeblich ist der
> **amtliche Verordnungstext**.

## 3. Anforderung, Baustein, Artefakt, Grenze

Die folgende Tabelle ordnet jeder relevanten Teil-Anforderung den konkreten
Baustein des Audit-Packs zu und benennt jeweils die **Grenze**.

| Anforderung (Art. 12)                                             | Technischer Baustein                                                              | Konkretes Artefakt im Audit-Pack                                                                               | Was NICHT gedeckt ist                                                                                                                                                                                                                                         |
| ----------------------------------------------------------------- | --------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Abs. 1:** automatische Ereignis-Aufzeichnung                    | Hook-getriggerte, automatische Aufzeichnung je Session (kein manuelles Zutun)     | `events.jsonl` (Prompts, sichtbare Antworten, Tool-Aufrufe pre/post, Shell-Befehle, Datei-Diffs), `session.md` | Erfasst wird nur, **was die Hooks sehen**; „Lebensdauer des Systems" und lückenlose Erfassung jedes OS-Side-Effects sind **nicht** garantiert                                                                                                                 |
| **Abs. 1/2:** Zeitliche Nachverfolgbarkeit                        | Zeitstempel je Ereignis, chronologische Kette                                     | Zeitstempel in `events.jsonl` / `hash-chain.jsonl`                                                             | Zeit stammt von der **lokalen Systemuhr**; keine vertrauenswürdige externe Zeitquelle (kein RFC-3161-Zeitstempeldienst)                                                                                                                                       |
| **Abs. 2 (a):** risikorelevante Ereignisse / wesentliche Änderung | Policy-Engine (allow/ask/deny), Risiko-Kennzeichnung riskanter Aktionen           | `policy-decisions.jsonl`, Risiko-Felder der Events                                                             | „Risiko i. S. v. Art. 79 Abs. 1" ist ein **Rechtsbegriff**; unsere Heuristik ist **Best-effort** (siehe [`POLICY.md`](./POLICY.md)); „wesentliche Änderung" wird **nicht** juristisch bewertet                                                                |
| **Abs. 2 (b):** Post-Market-Monitoring (Art. 72) erleichtern      | Maschinenlesbarer, weiterverarbeitbarer Export als Ground-Truth-Evidenz           | Forensik-/SIEM-Export (Elastic-ECS-JSONL + Hash-Manifest), signiertes Audit-Pack (`.zip`)                      | Das **Monitoring-System selbst** (Prozess, Auswertung, Melde-/Reaktionswege) ist **nicht** Teil des Tools; geliefert werden nur die Rohdaten/Belege                                                                                                           |
| **Abs. 2 (c):** Überwachung des Betriebs (Art. 26 Abs. 5)         | Live-Monitor + laufende Session-Aufzeichnung                                      | Live-Monitor (Prozess-Erkennung, read-only), Session-Liste                                                     | **Best-effort**, **nicht rückwirkend** (greift ab der nächsten Aktion), **Einzelplatz**                                                                                                                                                                       |
| **Abs. 3:** biometrische Zusatzangaben                            | nicht der Anwendungsfall                                                          | -                                                                                                              | **Vollständig außerhalb des Scopes** (kein biometrisches System)                                                                                                                                                                                              |
| **Beweiswert der Logs** (steht nicht wörtlich in Art. 12)         | Hash-Kette, Ed25519-Signatur, `verify` ohne Netzwerk, Fingerprint-Vertrauensanker | `hash-chain.jsonl`, `manifest` + `manifest.sig`, `verify --pack`                                               | **tamper-evident, nicht tamper-proof**; lokaler Schlüssel; komplette **Neu-Erzeugung** wird nur erkennbar, wenn du den Fingerprint früh an einer zweiten Stelle festhältst (siehe [`HASH-KETTE.md`](./HASH-KETTE.md), [`THREAT-MODEL.md`](./THREAT-MODEL.md)) |

## 4. Was das Audit-Pack liefert

Zum Teil von Art. 12, der ein **Ereignisprotokoll** verlangt, liefert das signierte
Audit-Pack (`auditwall-audit-pack.zip`, siehe
[`AUDIT-READINESS.md`](./AUDIT-READINESS.md)):

- **Event-Log** (`events.jsonl`): automatisch erzeugte, chronologische Ereignisse
  einer Agent-Session: Prompts, sichtbare Antworten, Tool-Aufrufe (redigiert),
  Shell-Befehle, Dateiänderungen und Git-Diffs, Policy- und
  Redaktionsereignisse.
- **Zeitstempel**: je Ereignis, aus der lokalen Systemuhr.
- **Hash-Kette** (`hash-chain.jsonl`): jedes Ereignis hängt in einer an die Session
  gebundenen Kette, **nachträgliche** Änderung, Kürzung oder
  Umsortierung wird beim `verify` **erkennbar** (tamper-evident).
- **Signatur** (`manifest` + `manifest.sig`): Ed25519-Signatur über das
  kanonische Manifest; der Beleg-Baum (`evidence/`) ist vollständig vom Manifest
  gedeckt.
- **Unabhängige Prüfung** (`verify --pack`): rechnet die Hash-Kette nach und prüft
  die Signatur. Das geht auf jedem Rechner mit installiertem AuditWall, ohne Netz
  und ohne die ursprüngliche Akte. Den Fingerprint vergleichst du auf einem anderen
  Weg, etwa am Telefon.

Die **aggregierte** Sicht über mehrere Sessions (Anzahl auditierter Sessions,
riskante Aktionen, Redaktionen, fehlende Nachweise) liefert der
Audit-Readiness-Report (`auditwall readiness`). Er ist eine
Standortbestimmung/Stichprobe, **kein** vollständiger Konformitätsnachweis.

## 5. Was ausdrücklich NICHT gedeckt ist

Das Audit-Pack betrifft **nur** den technischen Aufzeichnungs- und Integritätsteil.
**Nicht** geliefert werden insbesondere:

- **Die rechtliche Hochrisiko-Einstufung** (Art. 6, Anhang III) und die
  Zuordnung der Rolle (Anbieter/Betreiber). Das Tool entscheidet das nicht.
- **Anbieterseitige, systemintern erzeugte Protokolle** (Art. 19): AuditWall
  zeichnet die **beobachtbaren Handlungen** des Agenten über dessen Hooks auf,
  **nicht** die internen Protokolle des Modells oder des Anbieters (siehe
  [`KI-TRANSPARENZ.md`](./KI-TRANSPARENZ.md)).
- **Aufbewahrungsfristen** (z. B. „mindestens sechs Monate", Art. 26 Abs. 6):
  Das Tool legt Daten lokal ab; **Aufbewahrung, Fristen und Löschkonzept** sind
  eine **organisatorische** Aufgabe des Betreibers.
- **Zweckangemessenheit** der Protokollierung: Ob die erfassten Ereignisse für
  den konkreten Zweck „angemessen" sind, ist eine Bewertung des Einsatzkontexts.
- **Weitere Hochrisiko-Pflichten** neben Art. 12: u. a. Risikomanagement
  (Art. 9), Daten-Governance (Art. 10), technische Dokumentation (Art. 11 /
  Anhang IV), Transparenz gegenüber Betreibern (Art. 13), menschliche Aufsicht
  (Art. 14), Genauigkeit/Robustheit/Cybersicherheit (Art. 15),
  Qualitätsmanagement (Art. 17), Konformitätsbewertung/CE-Kennzeichnung,
  Registrierung. AuditWall deckt **keine** davon ab.
- **Biometrie-Spezifika** (Art. 12 Abs. 3): vollständig außerhalb des Scopes.
- **Vertrauenswürdige externe Zeit**: keine qualifizierten Zeitstempel.

Dazu kommen die allgemeinen Grenzen: Änderungen werden erkennbar, aber nicht verhindert,
die Prüfung von Shell-Befehlen und die Redaktion sind nicht lückenlos, und erfasst wird
nur, was der Agent meldet (siehe [`THREAT-MODEL.md`](./THREAT-MODEL.md) und
[`KI-TRANSPARENZ.md`](./KI-TRANSPARENZ.md)).

## 6. In einem Satz

> AuditWall liefert automatisch erzeugte, zeitgestempelte, verkettete, signierte und
> unabhängig prüfbare Ereignisprotokolle. Das ist ein technischer Baustein, **keine
> Compliance-Garantie**, kein Konformitätsnachweis und **kein Ersatz für die rechtliche
> Bewertung**.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
