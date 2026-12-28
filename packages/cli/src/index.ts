/**
 * auditwall — CLI von AuditWall.
 *
 * Befehle: `ingest`, `sessions`, `report`, `verify`, `selftest`, `doctor`,
 * `help` — alle vollständig lokal: keine Cloud-Aufrufe, kein offener Port,
 * keine Datenübertragung (siehe FREE_FOREVER.md).
 *
 * Dieses Modul exportiert den testbaren Kern der CLI; der Binär-Einstieg
 * liegt in `bin.ts`.
 */

/**
 * Offizieller Name der Kommandozeile von AuditWall.
 */
export const CLI_NAME = 'auditwall';

export { runCli, defaultContext } from './cli.js';
export { CliError, type CliContext } from './context.js';
export { parseArgs, type ArgSpec, type ParsedArgs } from './args.js';
export { formatBanner, generalHelp, commandHelp } from './help.js';
export { cliMeta, type CliMeta } from './meta.js';
export {
  parseRawIngestEvent,
  type RawAgent,
  type RawGit,
  type RawIngestEvent,
  type RawRisk,
  type RawTool,
} from './raw-event.js';
export { findOpenSession, resolveSessionRef } from './session-lookup.js';
export {
  ingestRawEvent,
  sanitizeWorkspace,
  PASSPHRASE_ENV,
  type EnrichContext,
  type EnrichCallback,
  type IngestOptions,
  type IngestResult,
} from './ingest-core.js';
export {
  captureGitEvidence,
  emptyGitEvidence,
  currentHead,
  needsGitEvidence,
  type GitEvidence,
  type GitEvidenceResult,
  type CaptureGitEvidenceOptions,
} from './git-evidence.js';
export { runIngest } from './commands/ingest.js';
export { runHook } from './commands/hook.js';
export {
  HOOK_AGENTEN,
  inspectHooks,
  runInstall,
  runUninstall,
  type HookAgentCli,
  type HookStatus,
} from './commands/install.js';
export { runSessions } from './commands/sessions.js';
export { runReport, countJsonlLines } from './commands/report.js';
export { runExport } from './commands/export.js';
export { runVerify, checkManifestFileHashes } from './commands/verify.js';
export { runVerifyPack } from './commands/verify-pack.js';
export {
  manualCheckHints,
  runNetworkSelftest,
  runSelftest,
  runtimeSocketCheck,
  scanRoots,
  staticNetworkScan,
  type SelftestCheck,
  type SelftestResult,
} from './commands/selftest.js';
export { publicKeyFingerprint, runDoctor } from './commands/doctor.js';
