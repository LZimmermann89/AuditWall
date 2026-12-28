/**
 * Reine Helfer des Policy-Editors (ohne DOM). Die UI zeigt die aufgelösten
 * Regeln und erlaubt es, Standardregeln zu aktivieren/deaktivieren und ihre
 * Aktion anzupassen. Beim Speichern werden hieraus die policy.json-Überschrei-
 * bungen berechnet — NUR für Regeln, die vom Standard abweichen (minimaler,
 * lesbarer policy.json-Inhalt). Benutzerdefinierte Regeln bleiben unangetastet
 * (der Main-Prozess bewahrt sie).
 */

import type {
  PolicyActionValue,
  PolicyConfigInput,
  PolicyRuleEntryInput,
  PolicyRuleView,
} from '../shared/types.js';

/** Auswählbare Aktionen im Editor (Spiegel von POLICY_ACTIONS). */
export const AKTIONEN: readonly PolicyActionValue[] = ['block', 'ask', 'flag'];

/** Deutsche Beschriftung einer Policy-Aktion. */
export function aktionLabel(aktion: string): string {
  switch (aktion) {
    case 'block':
      return 'blockieren';
    case 'ask':
      return 'nachfragen';
    case 'flag':
      return 'markieren';
    default:
      return aktion;
  }
}

/** Prüft, ob ein String eine gültige Policy-Aktion ist. */
export function istAktion(wert: string): wert is PolicyActionValue {
  return (AKTIONEN as readonly string[]).includes(wert);
}

/**
 * Wendet eine Bearbeitung (enabled/aktion) auf eine Regel in der Zeilenliste an
 * und liefert eine NEUE Liste (unveränderliche Aktualisierung für den State).
 */
export function aktualisiereRegel(
  rules: readonly PolicyRuleView[],
  id: string,
  patch: Partial<Pick<PolicyRuleView, 'enabled' | 'aktion'>>,
): PolicyRuleView[] {
  return rules.map((r) => (r.id === id ? { ...r, ...patch } : r));
}

/**
 * Berechnet die policy.json-Überschreibungen aus den (bearbeiteten) Zeilen.
 * Für Standardregeln wird ein Eintrag NUR erzeugt, wenn sie abweichen:
 *   - deaktiviert            → `{ id, enabled: false }`
 *   - Aktion ≠ Standard      → `{ id, aktion }`
 * Regeln im Standardzustand erzeugen keinen Eintrag (Default bleibt aktiv).
 */
export function baueStandardUeberschreibungen(
  rules: readonly PolicyRuleView[],
): PolicyRuleEntryInput[] {
  const eintraege: PolicyRuleEntryInput[] = [];
  for (const r of rules) {
    if (!r.standard) {
      continue;
    }
    if (!r.enabled) {
      eintraege.push({ id: r.id, enabled: false });
      continue;
    }
    if (r.standardAktion !== null && r.aktion !== r.standardAktion && istAktion(r.aktion)) {
      eintraege.push({ id: r.id, aktion: r.aktion });
    }
  }
  return eintraege;
}

/** Baut den vollständigen policy.json-Vorschlag (Save-Eingabe) aus den Zeilen. */
export function baueGespeichertePolicy(rules: readonly PolicyRuleView[]): PolicyConfigInput {
  return {
    schema_version: '0.1.0',
    hinweis: 'Mit dem Policy-Editor von AuditWall erzeugt.',
    rules: baueStandardUeberschreibungen(rules),
  };
}

/** Beschreibt eine Regeländerung gegenüber dem geladenen Zustand (Vorschau). */
export function offeneAenderungen(
  original: readonly PolicyRuleView[],
  bearbeitet: readonly PolicyRuleView[],
): string[] {
  const alt = new Map(original.map((r) => [r.id, r] as const));
  const texte: string[] = [];
  for (const n of bearbeitet) {
    const a = alt.get(n.id);
    if (a === undefined) {
      continue;
    }
    if (a.enabled !== n.enabled) {
      texte.push(`»${n.id}« ${n.enabled ? 'aktivieren' : 'deaktivieren'}`);
    }
    if (a.aktion !== n.aktion) {
      texte.push(`»${n.id}«: ${aktionLabel(a.aktion)} → ${aktionLabel(n.aktion)}`);
    }
  }
  return texte;
}
