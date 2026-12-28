# Audit-Session demo-2026-05-04-01

> Diese Datei ist ein Derivat aus `events.jsonl` und `manifest.json` und nicht Teil der Hash-Kette.
> Beweiskraft haben `events.jsonl`, `hash-chain.jsonl` und `manifest.json`: prüfbar mit `auditwall verify`.

| Feld | Wert |
| --- | --- |
| Agent | claude-code (Version: 1.2.3) |
| Modell | claude-opus-4 |
| Session-ID | demo-2026-05-04-01 |
| Workspace | default |
| Arbeitsverzeichnis | /home/dev/projekt-shop |
| Gestartet | 2026-05-04 09:00:00 UTC |
| Beendet | 2026-05-04 09:00:30 UTC |
| Redaktionsmodus | 2 (Standard: Inhalte redigiert) |
| Schema-Version | 0.1.0 |
| Tool-Version | 1.1.1 |
| Maschine (pseudonymisiert) | sha256:ca6b623d6ca27bc5 |

## Timeline

- **09:00:00**: Session gestartet (Agent: claude-code, Modell: claude-opus-4)
  - Erklärung: Eine Agent-Sitzung wurde gestartet (Ereignistyp „session.start“).
- **09:00:05**: User-Prompt eingereicht: „Bitte richte die CI ein und räume den Build-Ordner auf. Der Deploy-Key ist [R…“
  - Erklärung: Der Nutzer hat einen Prompt an die KI übermittelt (Ereignistyp „prompt.user“).
- **09:00:05**: Redaktion angewendet (Secret-Fund redigiert)
  - Erklärung: Der Secret-Scanner hat 1 Fundstelle(n) redigiert (Muster: aws-access-key-id). Rohwerte wurden nicht im Klartext gespeichert.
- **09:00:12**: Tool ausgeführt: Bash
  - Erklärung: Die KI hat einen Löschbefehl ausgeführt („rm -rf build/“). Laut Tool-Beschreibung: „Build-Ordner leeren“. Der Befehl endete erfolgreich (Exit-Code 0). Dauer laut Zeitmessung: 132 ms.
  - ⚠️ Risiko: mittel (destruktives-kommando:rm-rf)
- **09:00:20**: Tool ausgeführt: Bash
  - Erklärung: Die KI hat Tests ausgeführt („npm test“). Laut Tool-Beschreibung: „Testsuite ausführen“. Der Befehl endete erfolgreich (Exit-Code 0). 12 Tests bestanden. Dauer laut Zeitmessung: 4821 ms.
- **09:00:25**: Assistant-Antwort angezeigt: „Ich habe den Build-Ordner geleert und die Testsuite ausgeführt: alle 12 Tests…“
  - Erklärung: Die KI hat eine sichtbare Antwort ausgegeben (Ereignistyp „assistant.message“).
- **09:00:30**: Session beendet
  - Erklärung: Die Agent-Sitzung wurde beendet (Ereignistyp „session.end“).

## Integrität

- Events: 7
- Hash-Kette: gültig

## Erfassungsgrad

- Adapter: Claude Code (Agent-Kennung `claude-code`)
- In dieser Session real erfasste Ereignisarten: assistant.message, prompt.user, redaction.applied, session.end, session.start, tool.post
- Hinweis: Claude-Code-Hooks liefern den Lebenszyklus weitgehend vollständig (Session, Prompts, Assistant-Antworten, Tool-Aufrufe vor/nach Ausführung, Policy-Entscheidungen). Die internen „Gedanken" des Modells und Folgen im Betriebssystem, zu denen kein Hook auslöst, fehlen. AuditWall behauptet deshalb keine Vollständigkeit.
- Nicht (verlässlich) erfasst:
  - die Antwort einer Person im Freigabe-Dialog (Claude Code meldet sie nicht; belegt ist nur, ob die Aktion danach lief)
  - die internen „Gedanken" des Modells (sie sind nicht beobachtbar)
  - Folgen im Betriebssystem, zu denen Claude Code keinen Hook auslöst

---

_Erstellt lokal durch AuditWall. Es wurden keine Daten übertragen. Die Akte zeigt beobachtbare Handlungen. Die internen Gedanken des Modells zeigt sie nicht._
