/**
 * @auditwall/redactor — Secret-Scanner und Redaktionsmodi von AuditWall.
 *
 * Öffentliche API:
 * - patterns.ts: Muster-Bibliothek, Entropie-Detektor
 * - redact.ts:   redactText / redactValue (rekursiv), Findings ohne Rohwerte
 * - modes.ts:    die drei Redaktionsmodi (Default: Modus 2 „standard“)
 * - vault.ts:    verschlüsselter Rohdaten-Vault für Modus 3 (AES-256-GCM + scrypt)
 * - report.ts:   Einträge für redactions.jsonl + deutscher Markdown-Report
 *
 * Dieses Paket arbeitet vollständig offline und hat keine Runtime-Dependencies.
 */

export {
  ASSIGNMENT_ENTROPY_THRESHOLD,
  HIGH_ENTROPY_MIN_LENGTH,
  HIGH_ENTROPY_THRESHOLD,
  PATH_ENTROPY_OVERRIDE,
  SECRET_PATTERNS,
  SECRET_PATTERN_IDS,
  getSecretPattern,
  isLikelyFalsePositiveToken,
  isLikelyPathToken,
  shannonEntropy,
  type SecretPattern,
  type SecretSeverity,
} from './patterns.js';

export {
  SENSITIVE_KEY_VALUE_PATTERN_ID,
  redactText,
  redactValue,
  redactionPlaceholder,
  type RedactTextResult,
  type RedactValueResult,
  type RedactionFinding,
} from './redact.js';

export {
  DEFAULT_REDACTION_MODE,
  MODE_1_PLACEHOLDER,
  REDACTION_MODES,
  applyRedactionMode,
  isRedactionMode,
  type ApplyRedactionModeOptions,
  type RedactionMode,
  type RedactionModeResult,
} from './modes.js';

export {
  RAW_VAULT_SUBDIR,
  SCRYPT_COST,
  SCRYPT_MAX_COST,
  SCRYPT_MIN_COST,
  VAULT_VERSION,
  isAllowedScryptCost,
  decryptRaw,
  decryptRawText,
  encryptRaw,
  isVaultBlob,
  rawVaultPath,
  readVaultBlob,
  writeVaultBlob,
  type VaultBlob,
} from './vault.js';

export {
  REDACTION_REPORTS_SUBDIR,
  buildRedactionEntries,
  generateRedactionReport,
  severityLabel,
  writeRedactionReport,
  type RedactionLogEntry,
} from './report.js';
