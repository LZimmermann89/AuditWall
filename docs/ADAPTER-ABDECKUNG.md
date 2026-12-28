# Adapter-Abdeckung: Claude Code, Codex, Gemini CLI und Aider

AuditWall bindet mehrere KI-Coding-Agenten an. Drei davon (Claude Code,
Codex, Gemini CLI) liefern **Command-Hooks**; **Aider hat keinen Hook** und wird
über einen nachgelagerten Import seiner Analytics-JSONL angebunden. Jeder Adapter
übersetzt die vom jeweiligen Agenten gelieferten Ereignisse in das gemeinsame,
normalisierte Schema `0.1.0` und reicht sie an dieselbe Beweis-Pipeline
(Redaktion, Hash-Kette, Policy, Explainer). Die **Beweislogik ist identisch**,
der Unterschied liegt allein darin, **welche Ereignisse ein Agent überhaupt
liefert**.

Dieses Dokument stellt die Abdeckung aller vier Adapter gegenüber. AuditWall
zeichnet nicht alles auf; die Lücken je Agent stehen hier.

> **Kernaussage:** Was AuditWall erfassen und sperren kann, hängt vom Agenten ab.
>
> - **Claude Code** meldet am meisten: Session, Prompts, Antworten, Werkzeugaufrufe
>   mit Kennung, Bitten um Freigabe und Subagenten. Sperren und Rückfragen wirken.
> - **Codex** meldet Session, Prompts, Antworten, Werkzeugaufrufe mit Kennung, Bitten
>   um Freigabe und Subagenten, aber keine Exit-Codes und keine Websuche. Sperren
>   wirken. Eine Rückfrage kennt Codex nicht, dort erscheint nur eine Warnung. Die
>   Hooks laufen erst, wenn du ihnen in Codex mit `/hooks` vertraut hast.
> - **Gemini CLI** meldet Session, Prompts, Antworten und Werkzeugaufrufe, aber ohne
>   Kennung je Aufruf und ohne Bitten um Freigabe. Sperren und Rückfragen wirken.
> - **Aider** hat **keinen Hook**. Die einzige belegte strukturierte Quelle ist die
>   Analytics-JSONL mit reinen Metadaten: kein Prompt-Text, keine Antwort, kein
>   Shell-Befehl, kein Diff. AuditWall liest sie hinterher ein und kann nichts sperren.
>   Aiders **Remote**-Analytics ist dabei ausgeschaltet (`analytics: false`).
>
> Welcher Agent eine Akte erzeugt hat und wo seine Lücken liegen, steht in jeder
> Akte.

## 1. Woher der Erfassungsgrad kommt

Der ausgewiesene Erfassungsgrad stützt sich auf diese Daten:

- **Welcher Adapter** eine Session aufgezeichnet hat, steht in
  `manifest.session.agent.name` (`claude-code`, `codex`, `gemini-cli` oder `aider`).
  Bei Codex und Gemini CLI setzt ihn das Flag im eingetragenen Hook (`--codex`,
  `--gemini`), geraten wird er nicht.
- **Welche Ereignisarten real erfasst** wurden, leitet AuditWall aus den
  **tatsächlich protokollierten Events** (`events.jsonl`) ab. Die Zeile
  „In dieser Session real erfasste Ereignisarten" in `session.md` zählt nur, was
  wirklich in der Hash-Kette steht.
- Die Aufzählung „nicht (verlässlich) erfasst" beschreibt die **bekannten
  Plattformgrenzen** des Adapters (siehe unten), jeweils mit Grund.

Die zentrale Quelle dafür ist das Modul
`packages/audit-store/src/adapter-coverage.ts`. Es speist sowohl den
Erfassungsgrad-Hinweis in `session.md` (pro Session) als auch die
Adapter-Zeile der Beleg-Ansicht (pro Adapter).

## 2. Gegenüberstellung der Lebenszyklus-Ereignisse

| Ereignis / Kanal                             | Claude Code         | Codex             | Gemini CLI      | Aider           | Anmerkung                                                                                           |
| -------------------------------------------- | ------------------- | ----------------- | --------------- | --------------- | --------------------------------------------------------------------------------------------------- |
| Anbindungsart                                | Command-Hook        | Command-Hook      | Command-Hook    | Analytics-JSONL | Aider hat **keinen** Hook, daher nachgelagerter Import (`auditwall import-aider`)                   |
| Session-Start / -Ende                        | ✅                  | ✅                | ✅              | ✅              | `session.start` (mit Anlass, außer bei Aider) / `session.end`; bei Aider aus `cli session` / `exit` |
| User-Prompt                                  | ✅                  | ✅                | ✅              | ❌              | `prompt.user`; Aider liefert keinen Prompt-Text                                                     |
| Tool-Aufruf vor Ausführung                   | ✅                  | ⚠️ teilweise      | ✅              | ❌              | `tool.pre`; bei Codex fehlen Websuche und spätere Eingaben an laufende Programme                    |
| Tool-Aufruf nach Ausführung                  | ✅                  | ⚠️ teilweise      | ✅              | ❌              | `tool.post` / `tool.error`; bei Codex siehe Abschnitt 3                                             |
| Exit-Code von Shell-Befehlen                 | ⚠️ Fehlschlag       | ❌                | ⚠️ Fehlschlag   | ❌              | Claude und Gemini melden, dass ein Aufruf gescheitert ist                                           |
| Assistant-Antwort                            | ✅ (Stop-Hook)      | ✅ (Stop-Hook)    | ✅ (AfterAgent) | ⚠️ ohne Text    | Codex und Gemini: letzte sichtbare Antwort; Aider: nur **dass** ein Turn endete                     |
| Policy-Entscheidung protokolliert            | ✅                  | ✅                | ✅              | ⚠️ nachgelagert | `policy.decision`; bei Aider nur auf Metadaten-Basis                                                |
| Sperre wirkt vor der Ausführung              | ✅                  | ✅                | ✅              | ❌              | Aider läuft ohnehin nachträglich                                                                    |
| Rückfrage wirkt vor der Ausführung           | ✅                  | ❌ nur Warnung    | ✅              | ❌              | Bei Codex gelten danach seine eigenen Freigaberegeln                                                |
| Freigabe: Bitte und Ablehnung                | ⚠️ teilweise        | ⚠️ nur Bitte      | ❌              | ❌              | Die Antwort einer Person im Dialog meldet keiner der Agenten; belegt ist, ob die Aktion danach lief |
| Subagent-/Aufgaben-Ereignisse                | ⚠️ soweit geliefert | ⚠️ Start und Ende | ❌              | ❌              | Gemini und Aider liefern sie nicht                                                                  |
| Modell-interne Hooks (llm_request/-response) | ❌                  | ❌                | ❌              | ❌              | Gemini böte BeforeModel/AfterModel; AuditWall erfasst nur sichtbare Inhalte                         |
| Kennung zur Zuordnung vorher/nachher         | ✅                  | ✅                | ❌              | entfällt        | Ohne Kennung ordnet AuditWall über Werkzeug und Eingabe zu                                          |
| Git-Evidenz (Diff nach Datei-/Shell-Tool)    | ✅                  | ✅                | ✅              | ❌              | an den Tool-Events aus dem Repo; bei Aider gibt es keine Tool-Events                                |

Legende: ✅ erfasst · ⚠️ teilweise / best-effort · ❌ nicht erfasst.

## 3. Codex: was der Hook meldet und was nicht

Die Angaben stützen sich auf die [Hook-Dokumentation von
Codex](https://developers.openai.com/codex/hooks) und wurden mit Codex CLI 0.172.0
nachgestellt.

Am 28.12.2026 lief dazu eine echte Sitzung mit Codex CLI 0.180.0 auf dem Mac
(`codex exec`): Dateiänderung, Shell-Befehle und Antwort standen in der Akte, ein
`mkfs`-Aufruf wurde vor der Ausführung gesperrt, ein Testschlüssel geschwärzt.

- **Erst vertrauen, dann läuft es.** Codex führt neue und geänderte Hooks erst aus,
  wenn du ihnen in Codex mit `/hooks` vertraut hast. Hooks im Projektordner lädt es
  nur in Projekten, denen du vertraust. Ob beides geschehen ist, kann AuditWall nicht
  sehen; `auditwall doctor` erinnert daran.
  Auch `codex exec` überspringt Hooks in einem Projekt ohne Vertrauen und gibt dazu nur
  eine Warnung aus; in der Akte steht dann nichts.
- **Sperren wirken.** AuditWall antwortet mit `permissionDecision: "deny"`, und Codex
  führt den Aufruf nicht aus. Das gilt für Shell-Befehle, für `apply_patch` und für
  Aufrufe, die neuere Modelle aus JavaScript heraus starten.
- **Rückfragen gibt es nicht.** Aus `ask` wird eine sichtbare Warnung, in der Akte
  steht die Entscheidung mit `enforced: false`. Wer mehr will, stellt die Regel in
  `policy.json` auf `block`. Kommandos, die sich nicht vollständig prüfen lassen,
  sperrt AuditWall bei Codex, weil sonst Fülltext jede Sperre umginge.
- **Kein Exit-Code.** Zu Shell-Befehlen liefert Codex nur die Ausgabe. Ein
  gescheiterter Befehl steht deshalb als `tool.post` in der Akte.
- **Fehlende Ergebnisse.** Scheitert ein Werkzeug in Codex selbst, oder schreibt das
  Modell einen Patch über die Shell (`apply_patch <<'EOF'`), folgt kein
  `PostToolUse`. Die Akte zeigt dann nur die Planung, ohne Ergebnis und Git-Beleg.
- **Gar nicht gemeldet** werden Werkzeuge, die beim Anbieter laufen (Websuche), und
  Eingaben an ein Programm, das bereits läuft.

Nicht gelieferte Felder bleiben leer, statt mit erfundenen Werten gefüllt zu werden.

## 3a. Gemini CLI: hook-basiert, tool-/session-zentrisch

Gemini CLI liefert (wie Claude) Command-Hooks; der Adapter installiert sie in
`.gemini/settings.json` (`auditwall install gemini`, Hook-Kommando
`auditwall hook --gemini`). Erfasst werden:

- **Session-Grenzen** (`SessionStart` → `session.start`, `SessionEnd` →
  `session.end`),
- der **sichtbare User-Prompt** (`BeforeAgent.prompt` → `prompt.user`) und die
  **sichtbare Endantwort** (`AfterAgent.prompt_response` → `assistant.message`),
  beide Feldnamen wörtlich aus Geminis `docs/hooks/reference.md`,
- **Tool-Aufrufe** vor/nach Ausführung (`BeforeTool` → `tool.pre`, `AfterTool` →
  `tool.post`; ein Fehler in `tool_response.error` oder ein Exit-Code am Ende der
  Shell-Ausgabe → `tool.error`).

Grenzen:

- **Keine `tool_call_id`.** BeforeTool/AfterTool tragen keine Korrelations-ID; die
  Zuordnung eines `tool.pre` zu seinem `tool.post` ist daher **heuristisch**
  (Werkzeug und Eingabe), nicht kryptografisch belegt.
- **Rückfragen hängen an der Fassung.** Sperren (`decision: "deny"`) sind in der
  Referenz beschrieben. Rückfragen (`decision: "ask"`) wertet Gemini CLI laut
  Quelltext seit März 2026 aus; ältere Fassungen fahren nach ihren eigenen
  Freigaberegeln fort. Beides stützt sich auf Doku und Quelltext der Fassung 0.74.1
  und ist nicht an einer laufenden Gemini CLI nachgestellt.
- **Modell-interne Hooks werden nicht erfasst.** `BeforeModel`/`AfterModel`/
  `BeforeToolSelection` (mit `llm_request`/`llm_response`) tragen den rohen
  Modell-Ein-/Ausgabestrom, nicht die sichtbare Interaktion, und würden den bereits
  über BeforeAgent/AfterAgent erfassten Text doppeln.
- **Synchron im Agent-Loop.** Gemini-Hooks laufen synchron; ein niedriges Timeout
  (Default 5000 ms) hält die Latenz klein. Der Hook endet immer mit Exit 0; eine
  Entscheidung steht als JSON auf stdout.

Details: [`ADAPTER-GEMINI-CLI.md`](./ADAPTER-GEMINI-CLI.md).

## 3b. Aider: nur Metadaten aus der Analytics-JSONL (kein Hook)

Aider hat **keinen Command-Hook-/Lifecycle-Mechanismus** (belegt: Feature-Requests
für pre/post-prompt-Hooks bzw. eine Plugin-Architektur sind geschlossen/offen, aber
unimplementiert). Statt einen Hook einzutragen, verdrahtet `auditwall install aider`
Aiders belegte Config-Flags in `.aider.conf.yml`:

- `analytics-log: <…>.jsonl`: die **einzige belegte strukturierte Echtzeitquelle**
  (append-only JSONL),
- `analytics: false`: Aiders **Remote**-Analytics (PostHog/Mixpanel) bleibt **AUS**;
  die JSONL wird trotzdem lokal geschrieben (Beleg: `aider/analytics.py` schreibt,
  sobald `logfile` gesetzt ist, unabhängig vom Remote-Opt-in),
- `llm-history-file: <…>`: optionale lokale Inhaltsquelle (voller LLM-Dialog).

Die JSONL wird nachträglich mit `auditwall import-aider <datei.jsonl>` in dieselbe
Beweis-Pipeline eingespeist. Abgebildet werden nur belegte Lifecycle-Beacons:

- `cli session` → `session.start` (beginnt eine Session; `main_model` als Modell),
- `message_send` → `assistant.message` (belegt, **dass** und **wann** ein Modell-Turn
  endete, und das Modell; **ohne** Antworttext),
- `exit` → `session.end` (finalisiert die Session).

Grenzen (deutlich schwächer als Claude Code **und** Codex):

- **Nur Metadaten.** `properties` enthält ausschließlich Modell/Token/Kosten/
  `edit_format`/Flags/exit-`reason`: **keinen** Prompt-Text, **keine** LLM-Antwort,
  **keinen** Shell-Command, **kein** Diff. Es gibt daher **kein** `prompt.user` und
  **kein** `tool.pre`/`tool.post`.
- **Keine Session-ID im Format.** Die Analytics-JSONL trägt keine Session-ID
  (`user_id` ist eine stabile Installations-Kennung, keine Session-ID). Der Import
  gruppiert Sessions **heuristisch** aus der Ereignisreihenfolge (jedes
  `cli session` beginnt eine neue Session).
- **Kein synchroner Hook, keine Durchsetzung.** Der Import ist ein nachgelagerter
  Batch. Er kann nichts blockieren; die Policy bewertet nur die vorhandenen
  Metadaten.

Details: [`ADAPTER-AIDER.md`](./ADAPTER-AIDER.md).

## 4. Was für ALLE Adapter gilt

- Erfasst werden **beobachtbare, belegbare Handlungen**, nie die internen
  „Gedanken“ des Modells.
- **Nicht jeder OS-Side-Effect** ist über Hooks sichtbar (best-effort-Grenze,
  siehe [`THREAT-MODEL.md`](./THREAT-MODEL.md)).
- Die Bash-Klassifikation der Policy ist ein dokumentiertes Best-effort-Verfahren
  (siehe [`POLICY.md`](./POLICY.md) §5).
- Alles läuft ausschließlich lokal: kein Netzwerk, kein Port, keine Telemetrie.

## 5. Wo der Erfassungsgrad im Produkt sichtbar ist

- **`session.md`** jeder abgeschlossenen Session enthält einen Abschnitt `## Erfassungsgrad` mit
  dem Adapter, den real erfassten Ereignisarten und den bekannten Lücken.
- Die **Beleg-Ansicht** weist den Erfassungsgrad **pro Adapter**
  aus (Zeile „Aktive Adapter").
- Die maschinenlesbare Grundlage steht in
  `packages/audit-store/src/adapter-coverage.ts`.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
