/**
 * Risk-Scoring der Policy Engine.
 *
 * Aus den ausgelösten Regeln (Aktion + Kategorie) und Kontextsignalen wird ein
 * `risk = { score: 0–10, level, signals }` abgeleitet.
 *
 * MAPPING (dokumentiert, damit es prüfbar/testbar ist):
 *
 *   Basisgewicht je (Aktion, Kategorie) — siehe {@link RULE_WEIGHTS}:
 *     block · destruktiv/geheimnis-output/workspace .......... 9  (kritisch)
 *     block · aufzeichnung .................................. 9  (kritisch)
 *     block · sonstige ...................................... 8
 *     ask   · datenbank/geheimnis-pfad/produktion ........... 5
 *     ask   · aufzeichnung .................................. 5
 *     ask   · sonstige (vcs, netzwerk) ..................... 4
 *     flag  · mcp ........................................... 7  (hochriskant)
 *     flag  · sensibler-code ................................ 6  (Risiko hoch)
 *     flag  · sonstige (ausgabe) ........................... 4
 *
 *   Gesamt-Score = Basis (Maximum über alle Regeln)
 *                + Kombinationszuschlag: +1 je zusätzlicher Regel, max +2
 *                + Umgehungszuschlag: +1, falls der Classifier eine Umgehung
 *                  (suspicious) meldet
 *                → auf 0..10 begrenzt.
 *
 *   Stufen-Schwellen (siehe {@link RISK_LEVEL_THRESHOLDS}):
 *     0 → none · 1–3 → low · 4–5 → medium · 6–8 → high · 9–10 → critical
 */

import type { MatchedRule } from './rules.js';
import type { PolicyContext } from './context.js';
import type { PolicyAction, Risk, RiskLevel, RuleCategory } from './types.js';

/** Maximaler Score. */
export const MAX_SCORE = 10;

/** Basisgewicht je Aktion und Kategorie. */
export function ruleWeight(aktion: PolicyAction, kategorie: RuleCategory): number {
  if (aktion === 'block') {
    if (
      kategorie === 'destruktiv' ||
      kategorie === 'geheimnis-output' ||
      kategorie === 'workspace' ||
      kategorie === 'aufzeichnung'
    ) {
      return 9;
    }
    return 8;
  }
  if (aktion === 'ask') {
    if (
      kategorie === 'datenbank' ||
      kategorie === 'geheimnis-pfad' ||
      kategorie === 'produktion' ||
      kategorie === 'aufzeichnung'
    ) {
      return 5;
    }
    return 4;
  }
  // flag
  if (kategorie === 'mcp') return 7;
  if (kategorie === 'sensibler-code') return 6;
  return 4;
}

/** Untergrenzen (inklusive) je Risikostufe. */
export const RISK_LEVEL_THRESHOLDS: ReadonlyArray<{ min: number; level: RiskLevel }> = [
  { min: 9, level: 'critical' },
  { min: 6, level: 'high' },
  { min: 4, level: 'medium' },
  { min: 1, level: 'low' },
  { min: 0, level: 'none' },
];

/** Bildet einen Score auf eine Risikostufe ab. */
export function levelFromScore(score: number): RiskLevel {
  for (const { min, level } of RISK_LEVEL_THRESHOLDS) {
    if (score >= min) return level;
  }
  return 'none';
}

/**
 * Berechnet die Risiko-Bewertung aus den ausgelösten Regeln und dem Kontext.
 * `matched` leer ⇒ `{ score: 0, level: 'none', signals: [] }`.
 */
export function computeRisk(matched: readonly MatchedRule[], ctx: PolicyContext): Risk {
  if (matched.length === 0) {
    return { score: 0, level: 'none', signals: [] };
  }

  const basis = Math.max(...matched.map((r) => ruleWeight(r.aktion, r.kategorie)));
  const kombi = Math.min(2, matched.length - 1);
  const umgehung = ctx.segments.some((s) => s.suspicious);
  const score = Math.min(MAX_SCORE, basis + kombi + (umgehung ? 1 : 0));

  const signals = new Set<string>();
  for (const r of matched) signals.add(r.risk_signal);
  if (umgehung) signals.add('command-obfuscation');
  if (matched.length > 1) signals.add(`multiple-rules:${matched.length}`);

  return { score, level: levelFromScore(score), signals: [...signals] };
}
