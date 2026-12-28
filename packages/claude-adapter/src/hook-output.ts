/**
 * hook-output.ts — Erzeugung der Claude-Code-`PreToolUse`-Entscheidungsausgabe.
 *
 * FORMAT-ANNAHME (Quelle: offizielle Hook-Referenz
 * https://code.claude.com/docs/en/hooks, abgerufen 2026-07):
 *
 * Ein `PreToolUse`-Command-Hook teilt seine Entscheidung mit, indem er mit
 * Exit-Code 0 ein JSON-Objekt auf stdout schreibt:
 *
 *   {
 *     "hookSpecificOutput": {
 *       "hookEventName": "PreToolUse",
 *       "permissionDecision": "allow" | "deny" | "ask",
 *       "permissionDecisionReason": "<Begründung>"
 *     }
 *   }
 *
 * - `allow` → Tool wird ohne weitere Rückfrage ausgeführt.
 * - `deny`  → Tool wird blockiert; die Begründung geht an Claude.
 * - `ask`   → Entscheidung wird an den Nutzer eskaliert.
 * - Kein/leerer stdout (Exit 0) → normaler Berechtigungsfluss bleibt unberührt
 *   (entspricht dem dokumentierten Wert „defer").
 *
 * Diese Annahme ist in EINER Stelle (dieser Datei) gekapselt. Ändert
 * Claude Code das Format, muss nur hier angepasst werden. Für ältere Versionen
 * existiert zusätzlich das Legacy-Format `{ "decision": "block", "reason": … }`
 * (siehe {@link buildLegacyBlockDecision}).
 *
 * FAIL-OPEN-REGEL (AuditWall darf die Session nie zerstören):
 * Der reine LOGGING-Pfad blockiert nie. Kann die Policy nicht ausgewertet werden
 * oder tritt ein Fehler auf, wird KEINE Entscheidung ausgegeben ({@link NORMAL_FLOW_OUTPUT}) —
 * Claude führt sein normales Verhalten aus. Blockiert wird ausschließlich, wenn
 * die Policy-Engine `deny`/`ask` liefert.
 */

/** Name des Hook-Events in der Entscheidungsausgabe. */
export const PRE_TOOL_USE_HOOK_EVENT_NAME = 'PreToolUse';

/** Zulässige Policy-Entscheidungen im aktuellen Claude-Hook-Format. */
export type PolicyHookDecision = 'allow' | 'deny' | 'ask';

/** Struktur der aktuellen `PreToolUse`-Entscheidungsausgabe. */
export interface PreToolUseHookOutput {
  hookSpecificOutput: {
    hookEventName: typeof PRE_TOOL_USE_HOOK_EVENT_NAME;
    permissionDecision: PolicyHookDecision;
    permissionDecisionReason: string;
  };
}

/**
 * Ausgabe für „keine Entscheidung": leerer stdout. Claude Code lässt damit
 * seinen normalen Berechtigungsfluss unberührt. Das ist die Fail-open-Ausgabe
 * des Logging-Pfads.
 */
export const NORMAL_FLOW_OUTPUT = '';

/**
 * Baut die aktuelle `PreToolUse`-Entscheidungsausgabe (allow/deny/ask) mit
 * Begründung. Erzeugt nur die Datenstruktur — die Serialisierung übernimmt
 * {@link renderHookDecision}.
 */
export function buildHookDecision(
  decision: PolicyHookDecision,
  reason: string,
): PreToolUseHookOutput {
  return {
    hookSpecificOutput: {
      hookEventName: PRE_TOOL_USE_HOOK_EVENT_NAME,
      permissionDecision: decision,
      permissionDecisionReason: reason,
    },
  };
}

/**
 * Serialisiert eine Entscheidung zu dem String, der auf stdout geschrieben wird.
 * `null` (keine Entscheidung / Fail-open) → {@link NORMAL_FLOW_OUTPUT} (leer).
 */
export function renderHookDecision(output: PreToolUseHookOutput | null): string {
  if (output === null) {
    return NORMAL_FLOW_OUTPUT;
  }
  return JSON.stringify(output);
}

/**
 * Bequemlichkeit: baut UND serialisiert eine Entscheidung in einem Schritt.
 * `'none'` steht für den Fail-open-Fall (kein Blockieren, normaler Fluss).
 */
export function serializeHookDecision(decision: PolicyHookDecision | 'none', reason = ''): string {
  if (decision === 'none') {
    return NORMAL_FLOW_OUTPUT;
  }
  return renderHookDecision(buildHookDecision(decision, reason));
}

/** Legacy-Blockformat für ältere Claude-Code-Versionen. */
export interface LegacyBlockDecision {
  decision: 'block';
  reason: string;
}

/**
 * Baut die Legacy-Blockentscheidung `{ "decision": "block", "reason": … }`.
 * Nur für Kompatibilität mit älteren Claude-Code-Versionen vorgesehen; der
 * Standardweg ist {@link buildHookDecision} mit `permissionDecision: 'deny'`.
 */
export function buildLegacyBlockDecision(reason: string): LegacyBlockDecision {
  return { decision: 'block', reason };
}
