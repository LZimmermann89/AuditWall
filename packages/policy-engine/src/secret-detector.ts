/**
 * Eingebauter Minimal-Secret-Detektor der Policy Engine.
 *
 * Die Policy Engine importiert NICHT hart aus `@auditwall/redactor`
 * (Vermeidung eines Zyklus Adapter → Redactor → Policy). Der vollständige
 * Redactor-Detektor wird als {@link SecretDetector} injiziert. Fehlt er, greift
 * dieser konservative Fallback mit wenigen hochpräzisen Mustern (AWS-,
 * Anthropic-, OpenAI-, GitHub-, Slack-Schlüssel, PEM-Blöcke).
 *
 * GRENZE: Dieser Fallback erkennt WEIT WENIGER als der Redactor.
 * Für den Produktivbetrieb ist der injizierte Redactor-Detektor vorgesehen.
 */

import type { SecretDetector, SecretHit, SecretSeverity } from './types.js';

interface FallbackPattern {
  pattern_id: string;
  severity: SecretSeverity;
  regex: RegExp;
}

const FALLBACK_PATTERNS: readonly FallbackPattern[] = [
  {
    pattern_id: 'private-key-block',
    severity: 'critical',
    regex:
      /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/g,
  },
  { pattern_id: 'aws-access-key-id', severity: 'high', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { pattern_id: 'anthropic-api-key', severity: 'critical', regex: /\bsk-ant-[A-Za-z0-9_-]{16,}/g },
  {
    pattern_id: 'openai-api-key',
    severity: 'critical',
    regex: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g,
  },
  {
    pattern_id: 'github-token',
    severity: 'critical',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})/g,
  },
  { pattern_id: 'slack-token', severity: 'high', regex: /\bxox[abeoprs]-[A-Za-z0-9-]{10,}/g },
];

/**
 * Eingebauter Fallback-Detektor. Liefert je Muster HÖCHSTENS einen Treffer
 * (Existenz genügt der Engine); niemals den Rohwert.
 */
export const fallbackSecretDetector: SecretDetector = (text: string): readonly SecretHit[] => {
  if (text === '') return [];
  const hits: SecretHit[] = [];
  for (const pattern of FALLBACK_PATTERNS) {
    pattern.regex.lastIndex = 0;
    if (pattern.regex.test(text)) {
      hits.push({ pattern_id: pattern.pattern_id, severity: pattern.severity });
    }
  }
  return hits;
};
