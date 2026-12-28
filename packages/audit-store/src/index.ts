/**
 * @auditwall/audit-store — Event-Schema, append-only JSONL-Writer, Hash-Kette,
 * Manifest und globale Konfiguration von AuditWall.
 *
 * Alles arbeitet ausschließlich lokal auf dem Dateisystem: kein Netzwerk,
 * kein Port, keine Telemetrie (siehe FREE_FOREVER.md).
 */

export {
  SCHEMA_VERSION,
  schemaVersionSchema,
  EVENT_TYPES,
  eventTypeSchema,
  RISK_LEVELS,
  jsonValueSchema,
  EVENT_ID_REGEX,
  SHA256_HASH_REGEX,
  ISO_UTC_REGEX,
  isoUtcTimestampSchema,
  agentSchema,
  sessionContextSchema,
  timeSchema,
  toolSchema,
  POLICY_ACTIONS,
  policySchema,
  START_SOURCES,
  startSchema,
  parseStartSource,
  gitSchema,
  gitFileChangeSchema,
  riskSchema,
  explanationSchema,
  integritySchema,
  promptSchema,
  messageSchema,
  reasoningSchema,
  auditEventBaseSchema,
  auditEventSchema,
  auditEventInputSchema,
  validateEvent,
  parseEvent,
  parseEventInput,
  type EventType,
  type PolicyAction,
  type StartSource,
  type RiskLevel,
  type JsonValue,
  type AuditEvent,
  type AuditEventInput,
  type GitFileChange,
  type ValidationResult,
} from './schema.js';

export {
  ELEVATED_RISK_LEVELS,
  summarizeActions,
  describeOutcome,
  isApprovalRequest,
  isApprovalDenial,
  isObservation,
  isUnenforcedBlock,
  wasPrevented,
  type ActionOutcome,
  type ActionDecision,
  type ActionRecord,
  type SummarizeActionsOptions,
} from './action-outcomes.js';

export { ulid, newEventId } from './ulid.js';

export { canonicalJson } from './canonical.js';

export {
  EVENTS_FILE,
  HASH_CHAIN_FILE,
  sha256Prefixed,
  genesisHash,
  computeEventHash,
  appendToChain,
  verifyChain,
  verifyChainFiles,
  type HashChainEntry,
  type VerifyChainResult,
  type SessionFileReader,
} from './hash-chain.js';

export {
  SESSION_FILES,
  SESSION_LOCK_FILE,
  EVIDENCE_SUBDIRS,
  networkSelftestSchema,
  selftestOutcome,
  sessionManifestSchema,
  pseudonymizedMachineName,
  SessionStore,
  listSessions,
  listSessionsById,
  readLastEventHash,
  withOpenLock,
  loadSession,
  loadSessionManifest,
  renderSessionMd,
  type NetworkSelftestResult,
  type SelftestOutcome,
  type SessionManifest,
  type OpenSessionOptions,
  type SessionSummary,
  type LoadedSession,
} from './store.js';

export { SBOM_FILE_ENV, sbomHashOf, resolveSbomHash, type ResolveSbomHashOptions } from './sbom.js';

export {
  generateOpenSessionMd,
  generateSessionMd,
  type HashChainStatus,
  type SessionMdOptions,
} from './session-md.js';

export {
  adapterCoverage,
  AIDER_AGENT_NAME,
  canEnforcePolicy,
  CLAUDE_AGENT_NAME,
  CODEX_AGENT_NAME,
  GEMINI_AGENT_NAME,
  type AdapterCoverage,
} from './adapter-coverage.js';

export {
  changesFiles,
  parseMcpToolName,
  patchedFiles,
  runsCommands,
  toolCommand,
  toolFilePaths,
  toolKind,
  toolSearchPatterns,
  toolWorkingDir,
  type McpToolName,
  type ToolKind,
} from './tool-kinds.js';

export { commandNotOnPath, missingHookFiles } from './hook-files.js';

export {
  backupSettingsFile,
  hashHookEntries,
  hookEntries,
  hookSettingsPath,
  hooksInstalled,
  HookSettingsError,
  ineffectiveHookEvents,
  installHooks,
  isAuditWallHookCommand,
  missingInstalledHookFiles,
  uninstallHooks,
  type HookAgent,
  type HookEntry,
  type HookScope,
  type InstallHooksOptions,
  type InstallHooksResult,
  type UninstallHooksResult,
} from './hook-settings.js';

export {
  appendDateiSicher,
  assertRegulaereDatei,
  ordnerAnlegen,
  writeDateiSicher,
} from './fs-guards.js';

export {
  CONFIG_DIR_NAME,
  DEFAULT_REDACTION_MODE,
  offeneAblageordner,
  schliesseAblage,
  redactionModeSchema,
  configSchema,
  resolveAuditRoot,
  configDir,
  ensureConfig,
  loadConfig,
  ensureKeyPair,
  loadPublicKey,
  loadPrivateKey,
  publicKeyFingerprint,
  type RedactionMode,
  type AuditWallConfig,
  type KeyPairPaths,
} from './config.js';
