/**
 * @auditwall/claude-adapter — Übersetzung von Claude-Code-Hook-Events in das
 * normalisierte AuditWall-Schema 0.1.0 und Installer-Logik für Claudes
 * `.claude/settings.json`.
 *
 * Aufgabenteilung:
 *   - claude-events.ts     — tolerante Zod-Schemas/Parser der Hook-Payloads
 *   - normalize.ts         — Claude-Event → Rohevent der Ingest-Pipeline
 *   - hook-output.ts       — PreToolUse-Entscheidungsausgabe (allow/deny/ask)
 *   - settings-installer.ts: Hooks eintragen und ihr Hash fürs Manifest
 *
 * Dieses Paket arbeitet ausschließlich lokal: kein Netzwerk, kein Port, keine
 * Telemetrie. Es baut auf @auditwall/audit-store (Kanonisierung, Typen) auf und
 * verwendet die bestehende Ingest-Pipeline wieder, statt Beweislogik zu duplizieren.
 */

/** Agent-Kennung, unter der Claude-Code-Sessions im Audit Store erscheinen. */
export const ADAPTER_AGENT = 'claude-code';

export {
  CLAUDE_HOOK_EVENT_SCHEMAS,
  KNOWN_CLAUDE_HOOK_EVENTS,
  ClaudeEventParseError,
  genericClaudeEventSchema,
  sessionStartSchema,
  sessionEndSchema,
  userPromptSubmitSchema,
  messageDisplaySchema,
  stopSchema,
  preToolUseSchema,
  postToolUseSchema,
  permissionRequestSchema,
  subagentStartSchema,
  taskSchema,
  fileChangedSchema,
  compactSchema,
  schemaForClaudeEvent,
  parseClaudeHookPayload,
  safeParseClaudeHookPayload,
  type KnownClaudeHookEvent,
  type ParsedClaudePayload,
  type SafeParseClaudePayloadResult,
} from './claude-events.js';

export {
  CLAUDE_EVENT_TO_TYPE,
  CLAUDE_AGENT_NAME,
  normalizeClaudeEvent,
  type MappedClaudeEvent,
  type NormalizedRawEvent,
  type NormalizedGit,
  type NormalizeResult,
  type NormalizeOptions,
} from './normalize.js';

export {
  PRE_TOOL_USE_HOOK_EVENT_NAME,
  NORMAL_FLOW_OUTPUT,
  buildHookDecision,
  renderHookDecision,
  serializeHookDecision,
  buildLegacyBlockDecision,
  type PolicyHookDecision,
  type PreToolUseHookOutput,
  type LegacyBlockDecision,
} from './hook-output.js';

export {
  AUDITWALL_HOOK_EVENTS,
  CLAUDE_SESSION_END_TIMEOUT_SEC,
  computeHookConfigHash,
  installClaudeHooks,
  resolveClaudeSettingsPath,
} from './settings-installer.js';
