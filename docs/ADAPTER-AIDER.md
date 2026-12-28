# Adapter-Abdeckung: Aider

AuditWall bindet KI-Coding-Agenten an, indem ein **Adapter** die vom Agenten
gelieferten Ereignisse in das gemeinsame, normalisierte Schema `0.1.0` übersetzt
und an dieselbe Beweis-Pipeline (Redaktion, Hash-Kette, Policy, Explainer) reicht.
Die **Beweislogik ist identisch**, der Unterschied liegt allein darin, **welche
Ereignisse ein Agent überhaupt liefert**.

Dieses Dokument beschreibt die Abdeckung des **Aider-Adapters**
(`packages/aider-adapter`). Der Vergleich aller Agenten steht in
[`ADAPTER-ABDECKUNG.md`](./ADAPTER-ABDECKUNG.md).

> **Kernaussage:** Aider hat **keinen Command-Hook-/Lifecycle-Mechanismus**. Es gibt
> kein Claude/Codex-Äquivalent, das pro Ereignis ein JSON-Payload über stdin an
> einen Hook übergäbe. Die **einzige belegte, strukturierte Echtzeitquelle** ist
> Aiders **Analytics-JSONL** (`--analytics-log`). Diese liefert nur **Metadaten**
> (DASS/WANN + Modell/Token/Kosten), **nicht WAS** geändert wurde. Der
> Erfassungsgrad ist damit **deutlich niedriger als bei Claude Code, Codex und
> Gemini CLI**. AuditWall zeichnet Aider nur auf und kann dort nichts sperren.

## 1. Kein Hook in Aider

Aider bietet **keinen** Einhängepunkt für einen Pro-Ereignis-Command-Hook:

- **Kein pre/post-prompt-Hook.** Feature-Request
  [Aider-AI/aider#2045](https://github.com/Aider-AI/aider/issues/2045)
  (pre/post-prompt hooks) ist **geschlossen/unimplementiert**.
- **Keine Plugin-Architektur.** Feature-Request
  [Aider-AI/aider#1814](https://github.com/Aider-AI/aider/issues/1814)
  (Plugin-System) ist **offen/unimplementiert**.
- **`--notifications-command`** führt zwar einen Command aus, feuert aber nur
  „when LLM responses are ready" und übergibt **kein Event-/stdin-Payload**,
  taugt also nicht als Ereignisquelle
  ([Doku: notifications](https://aider.chat/docs/usage/notifications.html)).
- Die **Python-API** (`Coder.create`/`coder.run`) existiert, ist laut Doku aber
  „not officially supported or documented, and could change in future releases"
  ([Doku: scripting](https://aider.chat/docs/scripting.html)): kein tragfähiger,
  stabiler Adapter-Vertrag.

Es gibt also **nichts, worin sich ein Hook eintragen ließe.** Der Adapter erfasst
stattdessen über **dokumentierte Config-Flags** (siehe Abschnitt 4).

## 2. Die belegte Quelle: Analytics-JSONL

Aiders `Analytics.event()` schreibt **append-only, eine JSON-Zeile pro Ereignis**
(Quelle:
[aider/analytics.py](https://github.com/Aider-AI/aider/blob/main/aider/analytics.py)):

```python
log_entry = {
    "event": event_name,
    "properties": properties,
    "user_id": self.user_id,
    "time": int(time.time()),
}
with open(self.logfile, "a") as f:
    json.dump(log_entry, f)
    f.write("\n")
```

Belegte Zeilen (verbatim aus
[sample-analytics.jsonl](https://github.com/Aider-AI/aider/blob/main/aider/website/assets/sample-analytics.jsonl),
`user_id` gekürzt):

```jsonl
{"event": "cli session", "properties": {"main_model": "gemini/gemini-2.5-pro", "weak_model": "gemini/gemini-2.5-flash-lite", "editor_model": "gemini/gemini-2.5-pro", "edit_format": "diff-fenced"}, "user_id": "c42c4e6b-…", "time": 1755100327}
{"event": "message_send_starting", "properties": {}, "user_id": "c42c4e6b-…", "time": 1755100352}
{"event": "message_send", "properties": {"main_model": "gemini/gemini-2.5-pro", "edit_format": "ask", "prompt_tokens": 10006, "completion_tokens": 81, "total_tokens": 10087, "cost": 0.0133175, "total_cost": 0.0133175}, "user_id": "c42c4e6b-…", "time": 1755100406}
{"event": "command_code", "properties": {}, "user_id": "c42c4e6b-…", "time": 1755105446}
{"event": "auto_commits", "properties": {"enabled": true}, "user_id": "c42c4e6b-…", "time": 1755099880}
{"event": "exit", "properties": {"reason": "Unknown edit format"}, "user_id": "c42c4e6b-…", "time": 1755099880}
```

**Offline belegbar:** `--analytics-log <datei>` schreibt lokal, unabhängig vom
Remote-Opt-in: `analytics.py` beendet `event()` nur dann früh, wenn **weder**
Mixpanel **noch** PostHog **noch** ein `logfile` gesetzt ist
(`if not self.mp and not self.ph and not self.logfile: return`). Ein gesetztes
`logfile` genügt; **kein Netz** nötig. Die Tests arbeiten mit diesen Zeilen
(`packages/aider-adapter/src/events.test.ts`, `normalize.test.ts`).

**Format-Grenze:** `properties` enthält **nur** Metadaten (Modell, `edit_format`,
Token, Kosten, bool-Flags, exit-`reason`): **kein** Prompt-Text, **keine**
LLM-Antwort, **keinen** Shell-Command, **kein** Diff. Aider „never collects your
code, chat messages, keys or personal info"
([Doku: analytics](https://aider.chat/docs/more/analytics.html)).

## 3. Ereignis-Abbildung (aider → Schema 0.1.0)

Der Normalizer (`normalize.ts`) bildet **nur** die drei belegten, eindeutigen
Lifecycle-Ereignisse ab. Alles andere wird **ignoriert** statt geraten.

| Aider-Analytics-Event | Schema 0.1.0        | Belegter Inhalt                                            | Bleibt leer                 |
| --------------------- | ------------------- | ---------------------------------------------------------- | --------------------------- |
| `cli session`         | `session.start`     | `agent.model` (= `main_model`), `observed_at` (aus `time`) | -                           |
| `message_send`        | `assistant.message` | `agent.model`, `observed_at`                               | **kein** Antworttext        |
| `exit`                | `session.end`       | `observed_at`                                              | `reason` (kein Schema-Feld) |

Warum `message_send → assistant.message` (und **nicht** `prompt.user`):
`message_send` wird je Modell-Roundtrip **nach** der Antwort mit Token-/Kosten-
Accounting geschrieben (auch bei internen Reflection-Loops). Es belegt, **dass**
das Modell geantwortet hat, nicht, dass ein Nutzer etwas eingab. Ein Prompt-Text
liegt nicht vor; das Feld bleibt leer.

**Nicht abgebildet:**

- **`message_send_starting`**: nur die inhaltslose Vor-Hälfte eines Modell-Turns;
  würde `message_send` doppeln, trägt keinen Schema-relevanten Inhalt.
- **`command_*`** (z. B. `command_code`, `command_run`): Die `properties` sind
  **leer**; es gibt **keinen** Command-String, **kein** Tool-Ergebnis. Ein
  `tool.pre`/`tool.post` daraus zu bauen wäre eine Überzeichnung.
- **`auto_commits`** und ähnliche Flags: Konfigurations-/Statusmeldungen ohne
  Lifecycle-Bedeutung.

**Zeit:** `observed_at` wird aus Aiders `time` (Unix-**Sekunden**) abgeleitet
(`aiderTimeToIso`). Granularität ist **sekundengenau**; es gibt **keine**
`turn_id`/Event-UUID zur harten Zuordnung.

**Session-ID:** Aider-Analytics enthält **keine** Session-ID. `user_id` ist eine
**stabile Installations-Kennung**, **keine** Session-ID: sie wird **nicht** als
`session_id` verwendet. Ohne Injektion durch den Runner bleibt `session_id`
leer.

## 4. Installation: Config statt Hook

Da Aider keine Hook-Sektion kennt, trägt der Installer (`hooks-installer.ts`)
**keinen** Hook ein, sondern verdrahtet die Erfassung über **belegte Config-Flags**
in `.aider.conf.yml` (flache YAML-Zuordnung; Aider durchsucht Home, Git-Wurzel und
cwd: [Doku: aider_conf](https://aider.chat/docs/config/aider_conf.html),
[Doku: options](https://aider.chat/docs/config/options.html)):

```yaml
# >>> auditwall:aider BEGIN: automatisch verwaltet, nicht editieren
analytics-log: '<cwd>/.auditwall/aider-analytics.jsonl' # strukturierte Echtzeit-Events (Primärquelle)
analytics: false # Remote (PostHog/Mixpanel) aus; JSONL wird trotzdem lokal geschrieben
llm-history-file: '<cwd>/.auditwall/aider-llm.history' # Inhaltsquelle: voller LLM-Dialog
# <<< auditwall:aider END
```

Der Installer arbeitet wie der Codex-Installer, nur auf einem **markierten Block**
statt einem JSON-Merge (AuditWall bringt kein YAML-Paket mit):

- **Ergänzen statt Überschreiben:** fremde Zeilen/Kommentare/Keys bleiben unangetastet.
- **Backup vor jeder Änderung:** `.aider.conf.yml.auditwall-backup-<ts>`.
- **Idempotent:** ein identischer Block wird erkannt (`changed=false`).
- **Rückstandsfrei deinstallierbar:** `uninstall` entfernt exakt den markierten
  Block (inkl. der davor eingefügten Leerzeile).
- **Konflikte:** fremde Vorkommen der verwalteten Keys außerhalb des
  Blocks werden **gemeldet** (`conflictingKeys`), nicht stillschweigend dupliziert.

Weitere Inhaltsquellen (Pull-/Tail-Artefakte, kein gepushtes Event pro Aktion):

- `.aider.input.history` (User-Eingaben/Prompts + Slash-Commands),
- `.aider.chat.history.md` (Chat-Transkript),
- die per `--llm-history-file` gesetzte Datei (voller LLM-Dialog).

**Code-Änderungen** sind über Aiders Default-Git-Attribution autoritativ als
aider-erzeugt belegbar (`--attribute-author`/`--attribute-committer` → „(aider)";
`--attribute-co-authored-by` → `Co-authored-by`-Trailer;
[Doku: git](https://aider.chat/docs/git.html)).

## 5. Anbindung: nachgelagerter Batch-Import (kein Hook)

Aider hat **keinen** Command-Hook. Es gibt daher (anders als bei Claude/Codex/
Gemini) **kein** `auditwall hook --aider`. Die Anbindung ist ein eigenständiges
Batch-Kommando: `auditwall import-aider <analytics.jsonl>`. Es liest die
Analytics-JSONL **komplett** ein (`readFileSync` + `parseAiderJsonl`; **kein**
zeilenweises Live-Tailing), reicht jede Zeile an `normalizeAiderEvent` und von dort
in **dieselbe** Ingest-Pipeline wie `auditwall ingest`/`auditwall hook`
(Redaktion/Hash-Kette/Policy/Explainer). Die Adapter-Identität ist per
`agent.name = "aider"` gesetzt (siehe `packages/cli/src/commands/import-aider.ts`).

## 6. Gegenüberstellung der Lebenszyklus-Ereignisse

| Ereignis / Kanal                  | Claude Code    | Codex                     | **Aider**                 | Anmerkung                                                                                                                                                                                                                                               |
| --------------------------------- | -------------- | ------------------------- | ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Session-Start / -Ende             | ✅             | ✅                        | ✅ (`cli session`/`exit`) | DASS/WANN + Modell (aus Analytics)                                                                                                                                                                                                                      |
| Assistant-Antwort                 | ✅ (Stop-Hook) | ✅ (Stop-Hook)            | ⚠️ **nur DASS/WANN**      | `message_send`; **kein** Antworttext                                                                                                                                                                                                                    |
| User-Prompt                       | ✅             | ✅                        | ❌                        | kein Prompt-Text in der Analytics-JSONL                                                                                                                                                                                                                 |
| Tool-Aufruf vor/nach Ausführung   | ✅             | ⚠️ teilweise              | ❌                        | kein Command/Tool-Ergebnis/Diff in `properties`                                                                                                                                                                                                         |
| `/run`-Shell-Ausführung           | ✅             | ⚠️ teilweise              | ❌                        | `command_run` ohne Command/Output                                                                                                                                                                                                                       |
| Policy-Entscheidung/-Durchsetzung | ✅             | ✅ Sperren, ⚠️ Rückfragen | ❌                        | kein Approval-/Permission-Event, keine Durchsetzung                                                                                                                                                                                                     |
| Freigabe: Bitte und Ablehnung     | ⚠️ teilweise   | ⚠️ nur Bitte              | ❌                        | kein PermissionRequest-Äquivalent                                                                                                                                                                                                                       |
| Subagent-/Aufgaben-Ereignisse     | ⚠️             | ⚠️                        | ❌                        | Aider liefert sie nicht                                                                                                                                                                                                                                 |
| Modell/Token/Kosten               | ⚠️             | ⚠️                        | ✅ (Analytics)            | nur Aider liefert Kosten je Antwort                                                                                                                                                                                                                     |
| Git-Evidenz (Diff nach Änderung)  | ✅             | ✅                        | ❌                        | Claude/Codex hängen `diff_ref`/`head` via `enrich` an Tool-Events; `import-aider` tut das **nicht** (kein `enrich`, keine Tool-Events). Aider-Änderungen sind nur **außerhalb** der Audit-Kette über Git-Author-/`Co-authored-by`-Trailer attribuierbar |

Legende: ✅ erfasst · ⚠️ teilweise / nur Metadaten · ❌ nicht erfasst.

## 7. Was für ALLE Adapter gilt

- Erfasst werden **beobachtbare, belegbare Handlungen**, nie die internen
  „Gedanken“ des Modells.
- Nicht gelieferte Felder bleiben leer, statt mit erfundenen Werten
  gefüllt zu werden.
- Der Adapter arbeitet **ausschließlich lokal**: kein Netzwerk, kein Port, keine
  Telemetrie (auch nicht Aiders eigene: `analytics: false`).

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
