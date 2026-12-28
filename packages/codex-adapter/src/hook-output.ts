/**
 * hook-output.ts: Antwort an Codex vor der Ausführung eines Werkzeugs.
 *
 * Form nach https://developers.openai.com/codex/hooks (Abschnitt „PreToolUse“),
 * nachgelesen am 26.12.2026 auch im Quelltext von Codex CLI 0.172.0:
 *   - Ablehnen: `hookSpecificOutput.permissionDecision: "deny"` mit Begründung.
 *   - Rückfrage: gibt es nicht. Auf `"ask"` meldet Codex einen Fehler des Hooks und
 *     führt den Aufruf aus. Übrig bleibt eine sichtbare Warnung (`systemMessage`);
 *     danach gelten die eigenen Freigaberegeln von Codex.
 */

/** `deny` verhindert die Ausführung, `warn` zeigt nur eine Meldung. */
export type CodexDecision = 'deny' | 'warn';

/** Text für stdout. Codex verwirft eine Ablehnung ohne Begründung. */
export function serializeCodexDecision(decision: CodexDecision, reason: string): string {
  if (decision === 'warn') return JSON.stringify({ systemMessage: reason });
  return JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: reason.trim() === '' ? 'Von AuditWall gesperrt.' : reason,
    },
  });
}
