/**
 * @auditwall/policy-engine — Regeln, Klassifizierer, Pfad-Guard und Risk
 * Scoring von AuditWall.
 *
 * Öffentliche API:
 *   - types.ts:         Aktionen, Kategorien, Eingabe-/Risiko-Typen, Detektor.
 *   - classifier.ts:    Bash-Kommando in normalisierte Segmente zerlegen.
 *   - paths.ts:         Pfad-Guard (innerhalb/außerhalb Workspace), Geheimnis-Pfade.
 *   - file-access.ts:   Welche geschützten Dateien liest oder ändert die Aktion?
 *   - rules.ts:         die Standardregeln (block/ask/flag).
 *   - risk.ts:          Risk-Scoring (Score 0–10, Stufe, Signale).
 *   - engine.ts:        evaluate(input) → PolicyDecision.
 *   - policy-config.ts: policy.json laden/mergen (aktivieren/anpassen/erweitern).
 *
 * Die Abbildung einer Entscheidung auf das Claude-Code-Ausgabeformat liegt
 * NUR im Claude-Adapter (einzige Quelle des Wire-Formats).
 *
 * Das Paket arbeitet vollständig offline, hat als einzige Runtime-Abhängigkeit
 * `zod` und importiert KEINE anderen `@auditwall`-Pakete (die
 * Redactor-Secret-Erkennung wird als Callback injiziert).
 */

export {
  POLICY_ACTIONS,
  DECISION_ACTIONS,
  ACTION_SEVERITY,
  RISK_LEVELS,
  RULE_CATEGORIES,
  type PolicyAction,
  type DecisionAction,
  type RiskLevel,
  type Risk,
  type RuleCategory,
  type SecretSeverity,
  type SecretHit,
  type SecretDetector,
  type McpServerInfo,
  type PolicyInput,
} from './types.js';

export {
  classifyCommand,
  unwrapSegment,
  type CommandSegment,
  type SegmentOperator,
} from './classifier.js';

export {
  expandHome,
  resolveInsideWorkspace,
  type PathGrund,
  type PathResolution,
  type ResolveOptions,
} from './paths.js';

export { fallbackSecretDetector } from './secret-detector.js';

export { buildContext, type PolicyContext } from './context.js';

export {
  STANDARD_RULES,
  STANDARD_RULE_IDS,
  LONG_OUTPUT_MIN_CHARS,
  LONG_OUTPUT_MIN_LINES,
  getStandardRule,
  toMatchedRule,
  deletionTargetIsCatastrophic,
  isSensitiveSecretPath,
  touchesSensitiveCodeArea,
  type PolicyRule,
  type MatchedRule,
} from './rules.js';

export { isSecretToRead } from './file-access.js';

export {
  MAX_SCORE,
  RISK_LEVEL_THRESHOLDS,
  ruleWeight,
  levelFromScore,
  computeRisk,
} from './risk.js';

export {
  evaluate,
  defaultActiveRules,
  type PolicyDecision,
  type EvaluateOptions,
} from './engine.js';

export {
  CONFIG_DIR_NAME,
  POLICY_FILE,
  policyConfigSchema,
  resolvePolicy,
  loadPolicyConfig,
  loadResolvedPolicy,
  policyConfigPath,
  type PolicyConfig,
  type PolicyRuleEntry,
  type ResolvedPolicy,
} from './policy-config.js';

// Hinweis: Die Abbildung einer Policy-Entscheidung auf das
// Claude-Code-`PreToolUse`-Ausgabeformat ist NICHT hier gekapselt,
// sondern EINMALIG im Claude-Adapter (@auditwall/claude-adapter,
// `serializeHookDecision`/`buildHookDecision`) — das ist der einzige
// Produktivpfad. Ein zweiter Encoder desselben Wire-Formats würde bei einer
// Schema-Änderung von Claude Code auseinanderlaufen.
