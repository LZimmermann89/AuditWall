/**
 * Kern der Policy Engine: {@link evaluate} bildet eine {@link PolicyInput} auf
 * eine {@link PolicyDecision} ab.
 *
 * Ablauf:
 *   1. Kontext vorberechnen (Bash-Zerlegung, Pfad-Auflösung, Secret-Detektor),
 *   2. alle aktiven Regeln auswerten (Matcher-Fehler werden abgefangen, damit
 *      eine defekte Nutzerregel NIE die Agent-Session zerstört),
 *   3. strengste Aktion bestimmen (block ≻ ask ≻ flag ≻ allow),
 *   4. Risiko berechnen (siehe risk.ts),
 *   5. deutsche Begründung + kurze Agent-Begründung erzeugen.
 *
 * Sprache: Die Engine bewertet BEOBACHTBARE Kommandos/Pfade/Ausgaben.
 * Sie kann nicht jede Umgehung erkennen (siehe classifier.ts, docs/POLICY.md).
 */

import { buildContext } from './context.js';
import { computeRisk } from './risk.js';
import { STANDARD_RULES, toMatchedRule, type MatchedRule, type PolicyRule } from './rules.js';
import {
  ACTION_SEVERITY,
  type DecisionAction,
  type PolicyInput,
  type Risk,
  type SecretDetector,
} from './types.js';

/** Ergebnis einer Policy-Auswertung. */
export interface PolicyDecision {
  /** Strengste Aktion aller ausgelösten Regeln (`allow`, wenn keine). */
  aktion: DecisionAction;
  /** Alle ausgelösten Regeln, absteigend nach Aktions-Schwere sortiert. */
  matched_rules: MatchedRule[];
  /** Risiko-Bewertung. */
  risk: Risk;
  /** Ausführliche deutsche Begründung (für Log/`policy-decisions.jsonl`). */
  begruendung: string;
  /** Kurze deutsche Begründung für die Hook-Ausgabe an den Agenten. */
  reason_for_agent: string;
}

/** Optionen für {@link evaluate}. */
export interface EvaluateOptions {
  /** Aktive Regelmenge. Default: die standardmäßig aktiven Standardregeln. */
  rules?: readonly PolicyRule[];
  /** Secret-Detektor-Override (sonst `input.secret_detector` bzw. Fallback). */
  secretDetector?: SecretDetector;
}

/** Aktive Standardregeln (die mit `enabledByDefault`). */
export function defaultActiveRules(): PolicyRule[] {
  return STANDARD_RULES.filter((r) => r.enabledByDefault);
}

/** Wählt die strengste Aktion aus den ausgelösten Regeln. */
function decisionAction(matched: readonly MatchedRule[]): DecisionAction {
  let aktion: DecisionAction = 'allow';
  for (const r of matched) {
    if (ACTION_SEVERITY[r.aktion] > ACTION_SEVERITY[aktion]) aktion = r.aktion;
  }
  return aktion;
}

const AKTION_VERB: Record<DecisionAction, string> = {
  allow: 'erlaubt',
  block: 'blockiert',
  ask: 'freizugeben',
  flag: 'markiert',
};

const AKTION_AGENT_PREFIX: Record<DecisionAction, string> = {
  allow: '',
  block: 'Blockiert durch AuditWall-Policy',
  ask: 'Freigabe erforderlich (AuditWall-Policy)',
  flag: 'Als Risiko markiert (AuditWall-Policy)',
};

function buildBegruendung(
  aktion: DecisionAction,
  matched: readonly MatchedRule[],
  risk: Risk,
): string {
  if (aktion === 'allow' || matched.length === 0) {
    return 'Keine Policy-Regel ausgelöst, die Aktion ist nach den aktiven Standardregeln zulässig (Risiko: none).';
  }
  const teile = matched.map((r) => `[${r.id}] ${r.beschreibung} (${r.kategorie})`).join(' ');
  return (
    `Aktion »${aktion}« (${AKTION_VERB[aktion]}) ausgelöst durch ${matched.length} Regel(n): ${teile} ` +
    `Risiko: ${risk.level} (Score ${risk.score}/10, Signale: ${risk.signals.join(', ')}).`
  );
}

function buildReasonForAgent(aktion: DecisionAction, matched: readonly MatchedRule[]): string {
  if (aktion === 'allow' || matched.length === 0) return '';
  const primary = matched[0] as MatchedRule;
  const weitere = matched.length > 1 ? ` (+${matched.length - 1} weitere Regel(n))` : '';
  return `${AKTION_AGENT_PREFIX[aktion]}: ${primary.beschreibung} [Regel ${primary.id}]${weitere}`;
}

/** Wertet eine Eingabe gegen die (Standard-)Regeln aus. */
export function evaluate(input: PolicyInput, options: EvaluateOptions = {}): PolicyDecision {
  const ctx = buildContext(input, options.secretDetector);
  const rules = options.rules ?? defaultActiveRules();

  const matched: MatchedRule[] = [];
  for (const rule of rules) {
    let hit = false;
    try {
      hit = rule.matcher(ctx);
    } catch {
      // Defensiv: ein fehlerhafter Matcher (z. B. Nutzer-Regex) darf die
      // Auswertung — und damit die Agent-Session — niemals abbrechen.
      hit = false;
    }
    if (hit) matched.push(toMatchedRule(rule));
  }

  matched.sort((a, b) => ACTION_SEVERITY[b.aktion] - ACTION_SEVERITY[a.aktion]);

  const aktion = decisionAction(matched);
  const risk = computeRisk(matched, ctx);
  return {
    aktion,
    matched_rules: matched,
    risk,
    begruendung: buildBegruendung(aktion, matched, risk),
    reason_for_agent: buildReasonForAgent(aktion, matched),
  };
}
