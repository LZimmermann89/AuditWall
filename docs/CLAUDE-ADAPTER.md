# Claude-Code-Adapter

Der Claude-Code-Adapter (`@auditwall/claude-adapter`) übersetzt die
**beobachtbaren Ereignisse** einer Claude-Code-Session in das normalisierte
AuditWall-Schema `0.1.0` und installiert die dafür nötigen Command-Hooks in
Claudes `.claude/settings.json`. Er arbeitet ausschließlich lokal: kein
Netzwerk, kein Port, keine Telemetrie.

> **Grenze:** Der Adapter erfasst genau die Ereignisse, die Claude-Code-Hooks
> liefern, also **beobachtbare, belegbare Handlungen**. Nicht jede Wirkung eines
> Befehls ist über Hooks sichtbar.

## 1. Funktionsweise

Claude Code ruft an vielen Punkten der Session sogenannte **Command-Hooks** auf
und übergibt das Ereignis als JSON über `stdin`
([offizielle Hook-Referenz](https://code.claude.com/docs/en/hooks)). Der Adapter

1. **parst** die Hook-Payload tolerant (`claude-events.ts`, Zod-Schemas),
2. **normalisiert** sie in ein Rohevent (`normalize.ts`),
3. reicht dieses Rohevent an die **gemeinsame Ingest-Pipeline** weiter
   (`auditwall ingest`). Dort werden Inhalte redigiert (Redactor), eine
   deterministische Erklärung erzeugt (Explainer) und das Event append-only an
   die **Hash-Kette** gehängt (Audit Store). Die Timeline in `session.md` entsteht
   erst beim Abschluss der Sitzung oder mit `auditwall report`.

Redaktion, Hash-Kette und Manifest sind für alle Agenten dieselben, der Adapter
erzeugt nur die Eingabe.

Bei `PreToolUse` kann der Hook eine Aktion zusätzlich **blockieren**
(`hook-output.ts`, siehe Abschnitt 4).

## 2. Erfasste Ereignisse und Mapping-Tabelle

| Claude-Hook-Event    | normalisierter `event_type` | Quelle / Anmerkung                                                               |
| -------------------- | --------------------------- | -------------------------------------------------------------------------------- |
| `SessionStart`       | `session.start`             | Anlass (`source`), Modellkennung (`model`); siehe unten                          |
| `SessionEnd`         | `session.end`               | finalisiert die Session (einziger Abschluss)                                     |
| `UserPromptSubmit`   | `prompt.user`               | `prompt` (redigiert gespeichert)                                                 |
| `MessageDisplay`     | `assistant.message`         | sichtbare Assistant-Antwort                                                      |
| `Stop`               | `assistant.message`         | `last_assistant_message` (finale Turn-Antwort)                                   |
| `PreToolUse`         | `tool.pre`                  | `tool_name`, `tool_input`, vor der Ausführung                                    |
| `PostToolUse`        | `tool.post`                 | `tool_response`; `tool.error`, falls `tool_succeeded === false`                  |
| `PostToolUseFailure` | `tool.error`                | Tool-Fehler mit der Meldung aus `error`                                          |
| `PermissionRequest`  | `approval.requested`        | Bitte um Freigabe, Antwort noch offen                                            |
| `PermissionDenied`   | `approval.blocked`          | vom Auto-Modus abgelehnt, mit `reason`                                           |
| `SubagentStart`      | `subagent.start`            | Subagent gestartet                                                               |
| `SubagentStop`       | `subagent.stop`             | Subagent beendet                                                                 |
| `TaskCreated`        | `task.created`              | Plan-/Approval-Schritt                                                           |
| `TaskCompleted`      | `task.completed`            | Plan-/Approval-Schritt                                                           |
| `ConfigChange`       | `policy.decision`           | nur, wenn die Aufzeichnung danach abgeschaltet oder lückenhaft ist (siehe unten) |

Die Mapping-Tabelle liegt als Konstante `CLAUDE_EVENT_TO_TYPE` im Adapter vor.
`ConfigChange` steht dort nicht: Dieses Ereignis wertet `auditwall hook` selbst aus.

**Nicht abgebildete Events** (z. B. `PreCompact`, `PostCompact`, `FileChanged`,
`CwdChanged`, `Notification`) sowie **unbekannte/neue** Event-Namen werden
**ignoriert**. Der Normalizer liefert dann `{ kind: 'ignored', … }`, ein neues
Ereignis in Claude Code führt also zu keinem Absturz.

### Abgeschaltete Aufzeichnung

Claude Code übernimmt geänderte Einstellungen in der laufenden Sitzung. Schaltet
eine Änderung die Hooks ab (`disableAllHooks`, `allowManagedHooksOnly`) oder
nimmt sie einzelne Ereignisse heraus, kommt von da an nichts mehr in der Akte an.
Claude Code meldet die Änderung vorher über `ConfigChange`. AuditWall liest dann
alle Einstellungsdateien in der Rangfolge von Claude Code (Organisation, lokal,
Projekt, Nutzer) und hält eine Lücke als letzten Eintrag fest: Stufe `high`,
Signal `recording-off`, mit der Datei, die sie verursacht. Die Änderung selbst
wird nicht verhindert.

`auditwall doctor` prüft dasselbe außerhalb einer Sitzung und endet bei
abgeschalteten Hooks mit Exit-Code 1. Ebenso, wenn ein Hook mit festem Pfad ein
Programm oder Skript startet, das es nicht gibt. Pfade mit Variablen oder `~` löst
erst die Shell auf, sie werden nicht geprüft.

Grenzen: Claude Code meldet nur Änderungen an Dateien, nicht Vorgaben aus einer
Geräteverwaltung und nicht jede Änderung über Menübefehle. Wird das Programm
beendet oder ohne Hooks gestartet, entsteht kein Eintrag.

### So verhält sich der Adapter

- **Nur `SessionEnd` finalisiert die Session.** `Stop` feuert am Ende **jedes
  Turns**. Würde `Stop` die Session finalisieren (`session.end`), wäre die
  Session nach dem ersten Turn abgeschlossen und alle folgenden Events (nächster
  Prompt, weitere Tools) würden als Nachzügler abgelehnt. `Stop` wird deshalb auf
  `assistant.message` abgebildet und liefert die finale sichtbare Antwort des
  Turns.
- **Mehr Zeit für `SessionEnd`.** Claude Code gibt Hooks am Sitzungsende nur
  1,5 Sekunden. Der Abschluss prüft und versiegelt die ganze Akte, das dauert bei
  mehreren zehntausend Ereignissen länger. `install claude` setzt dort deshalb ein
  `timeout` von 30 Sekunden und ergänzt es bei älteren Installationen. Einen selbst
  gewählten Wert lässt es stehen.
- **Eine Sitzung, eine Akte.** Claude Code meldet `SessionStart` auch, wenn es das
  Gespräch verdichtet (`compact`) oder eine Sitzung fortsetzt (`resume`). Die
  `session_id` bleibt gleich, also läuft die offene Akte weiter, und der Anlass steht
  als `start.source` im Eintrag. Ist die Akte schon abgeschlossen, entsteht eine
  Folgeakte mit Verweis auf sie (siehe [`HASH-KETTE.md`](./HASH-KETTE.md),
  Abschnitt „Fortgesetzte Sitzungen“). Wechselt der Agent den Ordner, bleibt es bei
  derselben Akte. Nur ein mit `--workspace` genannter Workspace grenzt die Suche ein.
- **Eine Bitte um Freigabe ist noch keine Antwort.** `PermissionRequest` kommt,
  bevor jemand entschieden hat, und wird deshalb `approval.requested`. Die Antwort
  einer Person im Dialog meldet Claude Code nicht. Lief die Aktion danach, war sie
  freigegeben; folgt nichts, steht im Bericht „kein Ergebnis aufgezeichnet“.
  Belegt sind nur zwei Arten, auf die eine Aktion unterbleibt: AuditWall hat sie
  gesperrt (`policy.decision` mit `action: block` und `enforced: true`), oder der
  Auto-Modus hat sie abgelehnt (`PermissionDenied`).
- **Aufrufe werden über ihre Kennung verbunden.** `tool_use_id` steht als
  `tool.use_id` am Ereignis. `PermissionRequest` trägt keine Kennung und wird über
  Werkzeug und Eingabe zugeordnet.
- **Ältere Akten** führen die Bitte um Freigabe als `approval.blocked`. Die
  Berichte lesen sie bei Claude Code ohne Kennung als Bitte. Die Akte selbst bleibt
  unverändert.
- **Inhaltsfelder `prompt`/`message`.** Die Ingest-Pipeline liest die
  Inhaltsfelder unter den Schlüsseln `prompt` bzw. `message` (String oder
  `{text}`) und überführt sie intern in `prompt_text`/`message_text`. Der Adapter
  emittiert daher `prompt`/`message`.
- **Subagenten-Detailfelder** (`agent_type`, Ergebnis-Text) sind im Schema
  `0.1.0` nicht vorgesehen; erfasst werden Start und Stop des Subagenten mit
  Zeitstempel.

## 3. Installation und Deinstallation

Der Adapter (`settings-installer.ts`) trägt die Command-Hooks in
`.claude/settings.json` ein. Das Ändern der Datei übernimmt `hook-settings.ts` in
`@auditwall/audit-store`, gleich für Claude Code, Codex und Gemini CLI. Der Scope ist
wählbar:

- **User-Scope:** `~/.claude/settings.json`, bei gesetztem `CLAUDE_CONFIG_DIR` die
  `settings.json` in diesem Ordner
- **Projekt-Scope:** `<Projektverzeichnis>/.claude/settings.json`

```ts
import { uninstallHooks } from '@auditwall/audit-store';
import { installClaudeHooks, resolveClaudeSettingsPath } from '@auditwall/claude-adapter';

const settingsPath = resolveClaudeSettingsPath('user', { home: os.homedir() });

// Installieren (das Kommando muss »auditwall hook« oder »auditwall-hook« starten):
const ergebnis = installClaudeHooks({
  settingsPath,
  command: `node ${hookScriptPath}`, // z. B. .../hooks/auditwall-hook.mjs
});

// Rückstandsfrei entfernen:
uninstallHooks({ settingsPath });
```

Eigenschaften:

- **Merge statt Überschreiben:** Bestehende Settings und fremde Hooks bleiben
  unangetastet. Der Adapter fügt nur eigene Matcher-Gruppen hinzu.
- **Backup:** Vor jeder Änderung wird die Vorversion nach
  `settings.json.auditwall-backup-<Zeitstempel>` kopiert.
- **Idempotenz:** Eigene Einträge werden am Kommando erkannt und nicht dupliziert.
  Eine zweite Installation ändert nichts (`changed: false`). Ersetzt wird nur ein
  Eintrag, dessen Programm oder Skript es nicht mehr gibt (`replacedEvents`).
- **Rückstandsfreie Deinstallation:** `uninstall` entfernt ausschließlich die
  auditwall-Einträge. Steht ein auditwall-Hook mit einem fremden Hook in
  **derselben** Matcher-Gruppe, wird nur der auditwall-Hook entfernt, der fremde
  bleibt. Leer gewordene Event-Arrays und ein leeres `hooks`-Objekt werden sauber
  abgeräumt.
- **Robuste JSON-Behandlung:** Fehlt die Datei, wird sie angelegt. Ist sie **kein
  gültiges JSON**, wird sie **nicht verändert**, und eine Fehlermeldung nennt den Grund.

Erkennung: Ein Hook gehört zu AuditWall, wenn sein `command` das Programm `auditwall`
mit `hook` oder ein Skript `auditwall-hook` startet. Ein fremder Hook, der den Namen
nur erwähnt, bleibt unberührt.

### Hash der Hook-Konfiguration

`computeHookConfigHash(settings)` liefert einen stabilen
`sha256:<…>`-Hash **nur des auditwall-eigenen Anteils** der Settings. Der Wert
wird als sekundärer Nachweis in `manifest.hook_config_hash`
geführt. Er ist unabhängig von Schlüsselreihenfolge und unbeteiligten
Settings-Feldern; nur eine Änderung der auditwall-Hooks verändert ihn.

## 4. Blockieren gefährlicher Aktionen (`PreToolUse`)

Ein `PreToolUse`-Hook kann eine Aktion blockieren, indem er mit Exit-Code 0 ein
JSON auf `stdout` schreibt (Format aus der
[Hook-Referenz](https://code.claude.com/docs/en/hooks), gekapselt in
`hook-output.ts`):

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "allow | deny | ask",
    "permissionDecisionReason": "<Begründung>"
  }
}
```

- `deny` blockiert die Aktion, `ask` fragt dich, `allow` erlaubt sie.
- **Kein / leerer `stdout`** lässt Claudes normalen Berechtigungsfluss unberührt.

Für ältere Claude-Code-Versionen existiert zusätzlich das Legacy-Format
`{ "decision": "block", "reason": … }` (`buildLegacyBlockDecision`).

> **Fail-open:** Die reine **Aufzeichnung blockiert nie**. Kann eine Policy nicht ausgewertet werden oder
> tritt ein Fehler auf, wird **keine** Entscheidung ausgegeben, Claude verhält
> sich normal. Eingegriffen wird nur, wenn die Policy Engine `deny` oder `ask`
> liefert.

Welche Aktion tatsächlich `deny`/`ask` erhält, entscheidet die Policy-Engine
(`@auditwall/policy-engine`), nicht der Adapter. `hook-output.ts` stellt nur das
korrekte Ausgabeformat bereit.

## 5. Performance und Fehlertoleranz

- **Reine Übersetzung:** `normalizeClaudeEvent` ist synchron, ohne I/O und ohne
  Netzwerk, die eigentliche Last (Redaction, Hashing, Dateizugriff) liegt in der
  Ingest-Pipeline. Am längsten dauert der Start von Node.js für jeden Aufruf,
  dazu kommen in Git-Projekten die Git-Aufrufe für den Dateibeleg. Der Aufwand
  wächst nicht mit der Länge der Akte: Zum Anhängen genügt das Ende der Kette.
- **Fehlertoleranz:** Unbrauchbare, unbekannte oder nicht abgebildete Events
  werden ignoriert. Die Claude-Session läuft weiter.

## 6. Öffentliche API (Auszug)

| Modul                   | Wichtigste Exporte                                                                  |
| ----------------------- | ----------------------------------------------------------------------------------- |
| `claude-events.ts`      | `parseClaudeHookPayload`, `safeParseClaudeHookPayload`, `CLAUDE_HOOK_EVENT_SCHEMAS` |
| `normalize.ts`          | `normalizeClaudeEvent`, `CLAUDE_EVENT_TO_TYPE`, `NormalizedRawEvent`                |
| `hook-output.ts`        | `buildHookDecision`, `renderHookDecision`, `serializeHookDecision`                  |
| `settings-installer.ts` | `installClaudeHooks`, `resolveClaudeSettingsPath`, `computeHookConfigHash`          |

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
