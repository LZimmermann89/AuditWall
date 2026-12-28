/**
 * hook-output.ts: Antwort an Gemini CLI vor der Ausführung eines Werkzeugs.
 *
 * Form nach docs/hooks/reference.md (Abschnitt „BeforeTool“) im Repository
 * google-gemini/gemini-cli, nachgelesen am 26.12.2026 auch im Quelltext der Fassung
 * 0.74.1:
 *   - Ablehnen: `decision: "deny"` mit `reason`; der Text geht an das Modell.
 *   - Rückfrage: `decision: "ask"` öffnet den Freigabe-Dialog und zeigt dort
 *     `systemMessage`. Die Doku nennt diesen Wert nicht, der Quelltext wertet ihn seit
 *     März 2026 aus. Ältere Fassungen fahren nach ihren eigenen Freigaberegeln fort.
 */

export type GeminiDecision = 'deny' | 'ask';

/** Text für stdout; Gemini CLI erwartet dort ausschließlich dieses eine JSON-Objekt. */
export function serializeGeminiDecision(decision: GeminiDecision, reason: string): string {
  return JSON.stringify(
    decision === 'deny'
      ? { decision, reason: reason.trim() === '' ? 'Von AuditWall gesperrt.' : reason }
      : { decision, reason, systemMessage: reason },
  );
}
