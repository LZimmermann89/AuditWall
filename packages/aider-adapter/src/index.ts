/**
 * @auditwall/aider-adapter — Übersetzung von Aider-Analytics-Events (JSONL) in das
 * normalisierte AuditWall-Schema 0.1.0 und Config-Installer-Logik für Aiders
 * `.aider.conf.yml`.
 *
 * Aufgabenteilung (spiegelt @auditwall/codex-adapter, mit Abweichung):
 *   - events.ts          — tolerante Zod-Schemas/Parser der Analytics-JSONL-Zeilen
 *   - normalize.ts       — Aider-Event → Rohevent der (gemeinsamen) Ingest-Pipeline
 *   - hooks-installer.ts — Merge-Installer für `.aider.conf.yml` (Aider hat KEINE
 *                          Hooks; verdrahtet stattdessen die belegten Config-Flags)
 *   - config-hash.ts     — stabiler Hash der Aider-Konfiguration (im Manifest)
 *
 * Der Adapter mappt NUR das
 * Aider-Analytics-JSONL auf DASSELBE normalisierte Rohevent-Schema wie der
 * Codex-/Claude-Adapter. Redaction, Hash-Kette, Policy-Engine und Explainer werden
 * unverändert aus der bestehenden Pipeline (`packages/cli`) verwendet.
 *
 * GRENZEN: Aider hat KEIN Command-Hook-/
 * Lifecycle-Event-Format. Die einzige belegte strukturierte Echtzeitquelle ist die
 * Analytics-JSONL (`--analytics-log`), und deren `properties` enthält NUR Metadaten
 * (Modell/Token/Kosten/edit_format/Flags/exit-`reason`) — KEINEN Prompt-Text, KEINE
 * LLM-Antwort, KEINEN Shell-Command, KEIN Diff. Der Erfassungsgrad ist daher
 * DEUTLICH niedriger als bei Claude und schwächer als beim Codex-Adapter;
 * die Grenzen sind in docs/ADAPTER-AIDER.md ausgewiesen. Der Adapter
 * erfindet nichts und lässt nicht gelieferte Felder leer.
 *
 * Dieses Paket arbeitet ausschließlich lokal: kein Netzwerk, kein Port, keine
 * Telemetrie.
 */

/** Agent-Kennung, unter der Aider-Sessions im Audit Store erscheinen. */
export const ADAPTER_AGENT = 'aider';

export {
  aiderAnalyticsEventSchema,
  AiderEventParseError,
  parseAiderEvent,
  parseAiderJsonlLine,
  parseAiderJsonl,
  safeParseAiderEvent,
  safeParseAiderJsonlLine,
  type ParsedAiderEvent,
  type ParsedAiderJsonl,
  type SafeParseAiderEventResult,
  type SafeParseAiderResult,
} from './events.js';

export {
  AIDER_EVENT_TO_TYPE,
  AIDER_AGENT_NAME,
  normalizeAiderEvent,
  aiderTimeToIso,
  type MappedAiderEvent,
  type AiderNormalizedRawEvent,
  type AiderNormalizedGit,
  type AiderNormalizeResult,
  type AiderNormalizeOptions,
} from './normalize.js';

export {
  DEFAULT_AIDER_MARKER,
  AIDER_MANAGED_KEYS,
  AiderConfigInstallerError,
  aiderBlockMarkers,
  buildAiderBlock,
  resolveAiderConfigPath,
  installAiderConfig,
  uninstallAiderConfig,
  isAuditWallAiderInstalled,
  type AiderConfigScope,
  type InstallAiderConfigOptions,
  type InstallAiderConfigResult,
  type UninstallAiderConfigOptions,
  type UninstallAiderConfigResult,
} from './hooks-installer.js';

export {
  computeAiderConfigHash,
  extractAuditWallAiderEntries,
  type AiderConfigEntry,
  type AiderConfigHashOptions,
} from './config-hash.js';
