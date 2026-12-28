/**
 * @auditwall/gemini-cli-adapter — Übersetzung von Gemini-CLI-Command-Hook-Events
 * in das normalisierte AuditWall-Schema 0.1.0 und Installer-Logik für Gemini
 * CLIs `.gemini/settings.json`.
 *
 * Aufgabenteilung (spiegelt @auditwall/claude-adapter und
 * @auditwall/codex-adapter):
 *   - gemini-events.ts    — tolerante Zod-Schemas/Parser der Hook-Payloads
 *   - normalize.ts        — Gemini-Event → Rohevent der (gemeinsamen) Ingest-Pipeline
 *   - hook-output.ts: Antwort an Gemini CLI vor der Ausführung (Ablehnung, Rückfrage)
 *   - hooks-installer.ts: Hooks eintragen und ihr Hash fürs Manifest
 *
 * Der Adapter mappt NUR das Gemini-Hook-JSON auf
 * DASSELBE normalisierte Rohevent-Schema wie Claude/Codex. Redaction, Hash-Kette,
 * Policy-Engine und Explainer werden unverändert aus der bestehenden Pipeline
 * (`packages/cli`) verwendet.
 *
 * ERFASSUNG UND GRENZEN: Gemini-CLI-Command-Hooks liefern
 * Session-Grenzen, den sichtbaren User-Prompt (BeforeAgent.prompt), die sichtbare
 * Endantwort (AfterAgent.prompt_response) und Tool-Ereignisse (tool_name/tool_input,
 * AfterTool zusätzlich tool_response) — alle Feldnamen belegt in reference.md. NICHT
 * erfasst werden die modell-internen Hooks (BeforeModel/AfterModel mit
 * llm_request/llm_response) sowie approval/subagent/task (kein Gemini-Event dafür);
 * BeforeTool/AfterTool tragen keine tool_call_id (Korrelation heuristisch). Der
 * Adapter erfindet nichts und lässt nicht gelieferte Felder leer. Details
 * in docs/ADAPTER-GEMINI-CLI.md.
 *
 * Dieses Paket arbeitet ausschließlich lokal: kein Netzwerk, kein Port, keine
 * Telemetrie.
 */

/** Agent-Kennung, unter der Gemini-CLI-Sessions im Audit Store erscheinen. */
export const ADAPTER_AGENT = 'gemini-cli';

export {
  GEMINI_HOOK_EVENT_SCHEMAS,
  KNOWN_GEMINI_HOOK_EVENTS,
  GeminiEventParseError,
  genericGeminiEventSchema,
  geminiSessionStartSchema,
  geminiSessionEndSchema,
  geminiBeforeAgentSchema,
  geminiAfterAgentSchema,
  geminiBeforeToolSchema,
  geminiAfterToolSchema,
  resolveGeminiEventName,
  schemaForGeminiEvent,
  parseGeminiHookPayload,
  safeParseGeminiHookPayload,
  type KnownGeminiHookEvent,
  type ParsedGeminiPayload,
  type SafeParseGeminiPayloadResult,
} from './gemini-events.js';

export {
  GEMINI_EVENT_TO_TYPE,
  GEMINI_AGENT_NAME,
  normalizeGeminiEvent,
  type MappedGeminiEvent,
  type GeminiNormalizedRawEvent,
  type GeminiNormalizeResult,
  type GeminiNormalizeOptions,
} from './normalize.js';

export {
  computeGeminiHookConfigHash,
  GEMINI_HOOK_EVENTS,
  GEMINI_HOOK_TIMEOUT_MS,
  installGeminiHooks,
  resolveGeminiSettingsPath,
} from './hooks-installer.js';

export { serializeGeminiDecision, type GeminiDecision } from './hook-output.js';
