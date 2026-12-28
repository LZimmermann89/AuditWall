/**
 * @auditwall/export-pack — Audit-Pack-Kern.
 *
 * Enthält einen eigenen, deterministischen ZIP-Writer/-Reader (zero-dep,
 * Node-Bordmittel), die Erzeugung des signierten Audit-Packs
 * und die autarke Prüfung eines Packs (Hash-Kette + Manifest-Datei-Hashes +
 * Ed25519-Signatur) — alles vollständig lokal, offline, ohne Runtime-Dependency.
 *
 * Signatur-Grenze: tamper-evident, nicht tamper-proof. Der
 * Empfänger MUSS den Schlüssel-Fingerprint out-of-band abgleichen.
 */

export { crc32 } from './crc32.js';

export { buildZip, assertSichererArchivPfad, type ZipEntryInput } from './zip-writer.js';

export {
  readZip,
  readZipToMap,
  MAX_ENTRIES,
  MAX_ENTRY_UNCOMPRESSED_BYTES,
  MAX_TOTAL_UNCOMPRESSED_BYTES,
  type ZipEntry,
} from './zip-reader.js';

export { buildReadme } from './readme-template.js';

export { verifyManifestFileHashes, type ManifestHashCheck } from './manifest-hashes.js';

export {
  buildAuditPack,
  AUDIT_PACK_FILENAME,
  MANIFEST_SIG_FILENAME,
  PUBLIC_KEY_FILENAME,
  README_FILENAME,
  type BuildAuditPackOptions,
  type BuildAuditPackResult,
} from './audit-pack.js';

export {
  verifyAuditPack,
  verifyAuditPackFromMap,
  type VerifyPackOptions,
  type VerifyPackResult,
  type SignatureCheck,
  type KeySource,
} from './verify-pack.js';

// --- Reports und Readiness ---

export {
  renderPdf,
  measureText,
  wrapText,
  toWinAnsi,
  type PdfBlock,
  type PdfOptions,
} from './pdf-writer.js';

export {
  parseJsonlSafe,
  parseEventsSafe,
  summarizeActivity,
  istErhoehtesRisiko,
  extractKommando,
  extractDateipfad,
  extractMcpServer,
  signalKlartext,
  risikoKlartext,
  buildPlainLanguageSteps,
  plural,
  type ActivitySummary,
} from './report-model.js';

export {
  buildManagementReportModel,
  buildManagementReport,
  renderManagementHtml,
  renderManagementPdf,
  escapeHtml,
  type ManagementReportModel,
  type ManagementReportOptions,
  type ManagementReportOutput,
  type ManagementRisk,
  type ChainStatus,
} from './management-report.js';

export {
  buildForensicExport,
  toEcsRecord,
  forensicFieldMappingMarkdown,
  FORENSIC_OTHER_FORMATS,
  ECS_JSONL_FILENAME,
  ECS_HASH_MANIFEST_FILENAME,
  ECS_MAPPING_FILENAME,
  type ForensicExport,
} from './forensic-export.js';

export {
  collectDeveloperExport,
  DEV_EXPORT_INDEX_FILENAME,
  type DeveloperExport,
} from './dev-export.js';

export {
  buildReadinessReport,
  aggregateReadiness,
  READINESS_FOOTER,
  type RawSessionFiles,
  type ReadinessInput,
  type ReadinessData,
  type ReadinessReport,
  type RiskyActionGroup,
} from './readiness.js';

// --- Feature A: Team-Aggregation (Dateisystem, kein Server) ---

export {
  aggregateTeam,
  parseTrustMap,
  type PackSource,
  type AggregateTeamOptions,
  type TeamMetrics,
  type AggregatedPack,
  type RejectedPack,
  type MachineProjectRollup,
  type SignerInfo,
  type TeamAggregate,
} from './team-aggregate.js';

export { renderTeamHtml, renderTeamPdf } from './team-report.js';
