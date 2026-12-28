/**
 * Laden und Mergen von `policy.json` (aus `<root>/.auditwall/policy.json`).
 *
 * Prinzip: Die Standardregeln sind aktiv. Über `policy.json` kann
 * der Nutzer Regeln
 *   - deaktivieren  (`{ "id": "ask-git-push", "enabled": false }`),
 *   - in der Aktion anpassen (`{ "id": "ask-network-command", "aktion": "flag" }`),
 *   - eigene, musterbasierte Regeln hinzufügen (`match.command_regex` etc.).
 *
 * Tolerant gegenüber unbekannten Feldern: unbekannte Schlüssel werden von Zod
 * verworfen, nicht als Fehler behandelt (Vorwärtskompatibilität). Ungültige
 * Nutzer-Regex-Muster werden als Warnung gemeldet und übersprungen (die
 * Auswertung darf nie abbrechen).
 *
 * Dieses Modul liest optional eine Datei; die reine Merge-Logik
 * ({@link resolvePolicy}) ist dateifrei und damit gut testbar.
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { z } from 'zod';

import type { PolicyContext } from './context.js';
import { STANDARD_RULES, writeTargetNames, type PolicyRule } from './rules.js';
import { POLICY_ACTIONS, RULE_CATEGORIES, type RuleCategory } from './types.js';

/** Name des globalen Konfigurationsordners (identisch zu audit-store). */
export const CONFIG_DIR_NAME = '.auditwall';

/** Dateiname der Policy-Konfiguration. */
export const POLICY_FILE = 'policy.json';

/** Zod-Schema für einen einzelnen `match`-Block einer Nutzer-Regel. */
const matchSchema = z
  .object({
    tool_name: z.string().optional(),
    command_regex: z.string().optional(),
    path_regex: z.string().optional(),
    output_regex: z.string().optional(),
  })
  .optional();

/** Zod-Schema für einen Regel-Eintrag in `policy.json`. */
const policyRuleEntrySchema = z.object({
  id: z.string().min(1),
  enabled: z.boolean().optional(),
  aktion: z.enum(POLICY_ACTIONS).optional(),
  kategorie: z.string().optional(),
  beschreibung: z.string().optional(),
  risk_signal: z.string().optional(),
  match: matchSchema,
});

/** Zod-Schema für `policy.json` (tolerant: unbekannte Felder werden verworfen). */
export const policyConfigSchema = z.object({
  schema_version: z.string().optional(),
  hinweis: z.string().optional(),
  rules: z.array(policyRuleEntrySchema).optional(),
});

/** Geladene, validierte Policy-Konfiguration. */
export type PolicyConfig = z.infer<typeof policyConfigSchema>;

/** Ein Regel-Eintrag aus `policy.json`. */
export type PolicyRuleEntry = z.infer<typeof policyRuleEntrySchema>;

/** Ergebnis des Mergens: aktive Regeln + Warnungen (z. B. ungültige Regex). */
export interface ResolvedPolicy {
  rules: PolicyRule[];
  warnings: string[];
}

function isRuleCategory(value: string | undefined): value is RuleCategory {
  return value !== undefined && (RULE_CATEGORIES as readonly string[]).includes(value);
}

interface CompiledPatterns {
  toolName?: string;
  command?: RegExp;
  path?: RegExp;
  output?: RegExp;
}

function compilePatterns(
  id: string,
  match: NonNullable<PolicyRuleEntry['match']>,
  warnings: string[],
): CompiledPatterns {
  const compiled: CompiledPatterns = {};
  if (match.tool_name !== undefined) compiled.toolName = match.tool_name;
  const tryCompile = (muster: string | undefined, feld: string): RegExp | undefined => {
    if (muster === undefined) return undefined;
    try {
      return new RegExp(muster);
    } catch {
      warnings.push(`Policy-Regel »${id}«: ungültiges ${feld}-Muster »${muster}«: wird ignoriert.`);
      return undefined;
    }
  };
  const command = tryCompile(match.command_regex, 'command_regex');
  const pfad = tryCompile(match.path_regex, 'path_regex');
  const output = tryCompile(match.output_regex, 'output_regex');
  if (command !== undefined) compiled.command = command;
  if (pfad !== undefined) compiled.path = pfad;
  if (output !== undefined) compiled.output = output;
  return compiled;
}

function buildCustomMatcher(compiled: CompiledPatterns): (ctx: PolicyContext) => boolean {
  return (ctx: PolicyContext): boolean => {
    if (compiled.toolName !== undefined && ctx.toolName !== compiled.toolName) return false;
    let anyPattern = false;
    let matched = false;
    if (compiled.command !== undefined) {
      anyPattern = true;
      if (
        (ctx.command !== '' && compiled.command.test(ctx.command)) ||
        ctx.segments.some((s) => compiled.command !== undefined && compiled.command.test(s.text))
      ) {
        matched = true;
      }
    }
    if (compiled.path !== undefined) {
      anyPattern = true;
      const kandidaten = [...ctx.filePaths, ...writeTargetNames(ctx)];
      if (kandidaten.some((p) => compiled.path !== undefined && compiled.path.test(p))) {
        matched = true;
      }
    }
    if (compiled.output !== undefined) {
      anyPattern = true;
      if (ctx.toolOutput !== '' && compiled.output.test(ctx.toolOutput)) matched = true;
    }
    if (!anyPattern) {
      // Nur `tool_name` angegeben ⇒ Regel greift für dieses Tool.
      return compiled.toolName !== undefined;
    }
    return matched;
  };
}

function buildCustomRule(entry: PolicyRuleEntry, warnings: string[]): PolicyRule | null {
  if (entry.match === undefined) {
    warnings.push(`Policy-Regel »${entry.id}«: unbekannte ID ohne »match«-Block: wird ignoriert.`);
    return null;
  }
  const compiled = compilePatterns(entry.id, entry.match, warnings);
  const hatKriterium =
    compiled.toolName !== undefined ||
    compiled.command !== undefined ||
    compiled.path !== undefined ||
    compiled.output !== undefined;
  if (!hatKriterium) {
    warnings.push(
      `Policy-Regel »${entry.id}«: keine gültigen Kriterien im »match«-Block: wird ignoriert.`,
    );
    return null;
  }
  const kategorie: RuleCategory = isRuleCategory(entry.kategorie)
    ? entry.kategorie
    : 'sensibler-code';
  return {
    id: entry.id,
    beschreibung: entry.beschreibung ?? `Benutzerdefinierte Regel ${entry.id}.`,
    aktion: entry.aktion ?? 'flag',
    kategorie,
    risk_signal: entry.risk_signal ?? `custom:${entry.id}`,
    enabledByDefault: true,
    matcher: buildCustomMatcher(compiled),
  };
}

/**
 * Mischt die Standardregeln mit der Nutzer-Konfiguration. Dateifrei und
 * deterministisch. Standardregeln behalten ihre Reihenfolge; eigene Regeln
 * werden angehängt.
 */
export function resolvePolicy(config: PolicyConfig): ResolvedPolicy {
  const warnings: string[] = [];
  const map = new Map<string, PolicyRule>();
  for (const rule of STANDARD_RULES) map.set(rule.id, rule);

  for (const entry of config.rules ?? []) {
    const existing = map.get(entry.id);
    if (existing !== undefined) {
      if (entry.enabled === false) {
        map.delete(entry.id);
        continue;
      }
      if (entry.aktion !== undefined || entry.beschreibung !== undefined) {
        map.set(entry.id, {
          ...existing,
          aktion: entry.aktion ?? existing.aktion,
          beschreibung: entry.beschreibung ?? existing.beschreibung,
        });
      }
      continue;
    }
    if (entry.enabled === false) continue; // Deaktivieren einer unbekannten ID ⇒ No-op.
    const custom = buildCustomRule(entry, warnings);
    if (custom !== null) map.set(entry.id, custom);
  }

  return { rules: [...map.values()], warnings };
}

/** Pfad der Policy-Konfiguration unterhalb eines Audit-Roots. */
export function policyConfigPath(root: string): string {
  return path.join(root, CONFIG_DIR_NAME, POLICY_FILE);
}

/**
 * Lädt und validiert `policy.json`. Fehlt die Datei, wird eine leere
 * Konfiguration (nur Standardregeln) zurückgegeben. Ungültiges JSON/Schema
 * wirft einen Fehler mit deutscher Meldung.
 */
export function loadPolicyConfig(root: string): PolicyConfig {
  const pfad = policyConfigPath(root);
  if (!existsSync(pfad)) {
    return {};
  }
  let roh: unknown;
  try {
    roh = JSON.parse(readFileSync(pfad, 'utf8'));
  } catch {
    throw new Error(`Policy-Konfiguration ${pfad} ist kein gültiges JSON.`);
  }
  const result = policyConfigSchema.safeParse(roh);
  if (!result.success) {
    const details = result.error.issues
      .map((i) => `${i.path.length > 0 ? i.path.join('.') : '(Wurzel)'}: ${i.message}`)
      .join('; ');
    throw new Error(`Policy-Konfiguration ${pfad} ist ungültig: ${details}`);
  }
  return result.data;
}

/** Bequemlichkeit: lädt die Datei und liefert die aufgelöste Regelmenge. */
export function loadResolvedPolicy(root: string): ResolvedPolicy {
  return resolvePolicy(loadPolicyConfig(root));
}
