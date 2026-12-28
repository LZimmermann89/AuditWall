/**
 * @auditwall/codex-adapter — Übersetzung von Codex-Command-Hook-Events in das
 * normalisierte AuditWall-Schema 0.1.0 und Installer-Logik für Codex'
 * `.codex/hooks.json`.
 *
 * Aufgabenteilung (spiegelt @auditwall/claude-adapter):
 *   - codex-events.ts    — tolerante Zod-Schemas/Parser der Hook-Payloads
 *   - normalize.ts       — Codex-Event → Rohevent der (gemeinsamen) Ingest-Pipeline
 *   - hooks-installer.ts: Hooks eintragen und ihr Hash fürs Manifest
 *   - hook-output.ts: Antwort an Codex vor der Ausführung (Ablehnung, Warnung)
 *
 * Der Adapter mappt NUR das
 * Codex-Hook-JSON auf DASSELBE normalisierte Rohevent-Schema wie der
 * Claude-Adapter. Redaction, Hash-Kette, Policy-Engine und Explainer werden
 * unverändert aus der bestehenden Pipeline (`packages/cli`) verwendet.
 *
 * Was Codex nicht liefert, steht in normalize.ts und in docs/ADAPTER-ABDECKUNG.md; die
 * Felder bleiben dann leer.
 *
 * Dieses Paket arbeitet ausschließlich lokal: kein Netzwerk, kein Port, keine
 * Telemetrie.
 */

/** Agent-Kennung, unter der Codex-Sessions im Audit Store erscheinen. */
export const ADAPTER_AGENT = 'codex';

export {
  CODEX_HOOK_EVENT_SCHEMAS,
  KNOWN_CODEX_HOOK_EVENTS,
  CodexEventParseError,
  genericCodexEventSchema,
  codexSessionStartSchema,
  codexSessionEndSchema,
  codexUserPromptSchema,
  codexPreToolUseSchema,
  codexPermissionRequestSchema,
  codexPostToolUseSchema,
  codexStopSchema,
  resolveCodexEventName,
  schemaForCodexEvent,
  parseCodexHookPayload,
  safeParseCodexHookPayload,
  type KnownCodexHookEvent,
  type ParsedCodexPayload,
  type SafeParseCodexPayloadResult,
} from './codex-events.js';

export {
  CODEX_EVENT_TO_TYPE,
  CODEX_AGENT_NAME,
  normalizeCodexEvent,
  type MappedCodexEvent,
  type CodexNormalizedRawEvent,
  type CodexNormalizedGit,
  type CodexNormalizeResult,
  type CodexNormalizeOptions,
} from './normalize.js';

export {
  CODEX_HOOK_EVENTS,
  CODEX_SESSION_END_TIMEOUT_SEC,
  computeCodexHookConfigHash,
  installCodexHooks,
  resolveCodexHooksPath,
} from './hooks-installer.js';

export { serializeCodexDecision, type CodexDecision } from './hook-output.js';
