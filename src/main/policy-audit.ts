/**
 * Audit-Protokoll für Policy-Änderungen (jede Regeländerung ist ein
 * belegbares Ereignis). Änderungen an `policy.json` werden über den Editor
 * geschrieben — und JEDE Änderung hängt einen hash-verketteten Eintrag an
 * `<root>/.auditwall/policy-audit.jsonl` an. So bleibt nachvollziehbar, WANN
 * WELCHE Regel aktiviert/deaktiviert/angepasst wurde (tamper-evident, nicht
 * tamper-proof — analog zur Session-Hash-Kette).
 *
 * Die Kern-Berechnung ({@link buildPolicyAuditEntry}) ist dateifrei und
 * deterministisch (Hash über die kanonischen Bytes, kein Date.now()), damit sie
 * unter vitest ohne Electron und ohne Wanduhr prüfbar ist. Es wird KEINE
 * Krypto-Logik dupliziert: Hashing (`sha256Prefixed`) und Kanonisierung
 * (`canonicalJson`) stammen aus @auditwall/audit-store.
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

import {
  appendDateiSicher,
  canonicalJson,
  configDir,
  ordnerAnlegen,
  sha256Prefixed,
} from '@auditwall/audit-store';

import { assertInsideRoot } from './path-guard.js';

/** Dateiname des Policy-Audit-Protokolls (neben policy.json im Konfig-Ordner). */
export const POLICY_AUDIT_FILE = 'policy-audit.jsonl';

/** Schema-Version der Policy-Audit-Einträge. */
export const POLICY_AUDIT_SCHEMA_VERSION = '0.1.0';

/** Ein einzelner, hash-verketteter Eintrag im Policy-Audit-Protokoll. */
export interface PolicyAuditEntry {
  schema_version: string;
  kind: 'policy.change';
  observed_at: string;
  summary: string;
  /** Anzahl der Regel-Einträge in der neuen policy.json. */
  rule_count: number;
  /** Menschenlesbare Liste der Änderungen gegenüber dem Vorzustand. */
  changes: string[];
  prev_entry_hash: string;
  entry_hash: string;
}

/** Genesis-Anker der Policy-Audit-Kette (analog genesisHash der Session). */
export function policyAuditGenesis(): string {
  return sha256Prefixed('auditwall-policy-audit-genesis');
}

/**
 * Baut einen Policy-Audit-Eintrag samt `entry_hash`. Der Hash bindet den
 * Vorgänger-Hash und die kanonischen Bytes des Eintrags (ohne `entry_hash`),
 * exakt wie die Session-Ereigniskette. Deterministisch für gegebenes
 * `observed_at`.
 */
export function buildPolicyAuditEntry(
  prevHash: string,
  fields: { observedAt: string; summary: string; ruleCount: number; changes: string[] },
): PolicyAuditEntry {
  const ohneHash = {
    schema_version: POLICY_AUDIT_SCHEMA_VERSION,
    kind: 'policy.change' as const,
    observed_at: fields.observedAt,
    summary: fields.summary,
    rule_count: fields.ruleCount,
    changes: fields.changes,
    prev_entry_hash: prevHash,
  };
  const entryHash = sha256Prefixed(`${prevHash}\n${canonicalJson(ohneHash)}`);
  return { ...ohneHash, entry_hash: entryHash };
}

/** Pfad des Policy-Audit-Protokolls unterhalb eines Audit-Roots. */
export function policyAuditPath(root: string): string {
  return path.join(configDir(root), POLICY_AUDIT_FILE);
}

/**
 * Liest den `entry_hash` des letzten Protokolleintrags (oder den Genesis-Anker,
 * wenn es noch keinen gibt). Fail-safe: eine kaputte letzte Zeile wird als
 * „Kette neu ab Genesis" behandelt — der Anhang bleibt möglich (kein Absturz).
 */
export function readLastPolicyAuditHash(root: string): string {
  const pfad = policyAuditPath(root);
  if (!existsSync(pfad)) {
    return policyAuditGenesis();
  }
  let inhalt: string;
  try {
    inhalt = readFileSync(pfad, 'utf8');
  } catch {
    return policyAuditGenesis();
  }
  const zeilen = inhalt.split('\n').filter((z) => z.trim() !== '');
  const letzte = zeilen[zeilen.length - 1];
  if (letzte === undefined) {
    return policyAuditGenesis();
  }
  try {
    const parsed = JSON.parse(letzte) as { entry_hash?: unknown };
    if (typeof parsed.entry_hash === 'string' && parsed.entry_hash !== '') {
      return parsed.entry_hash;
    }
  } catch {
    // Kaputte letzte Zeile → ab Genesis weiter (kein Orakel, kein Absturz).
  }
  return policyAuditGenesis();
}

/**
 * Hängt einen Policy-Audit-Eintrag contained an (`<root>/.auditwall/…`). Legt
 * den Konfig-Ordner bei Bedarf an und prüft, dass er innerhalb der Audit-Wurzel
 * liegt (fail-closed). Liefert den geschriebenen Eintrag zurück.
 */
export function appendPolicyAuditEntry(
  root: string,
  fields: { observedAt: string; summary: string; ruleCount: number; changes: string[] },
): PolicyAuditEntry {
  const dir = configDir(root);
  ordnerAnlegen(dir);
  // Defense-in-depth: der Konfig-Ordner MUSS innerhalb der Audit-Wurzel liegen.
  assertInsideRoot(dir, root);
  const prevHash = readLastPolicyAuditHash(root);
  const entry = buildPolicyAuditEntry(prevHash, fields);
  appendDateiSicher(policyAuditPath(root), `${JSON.stringify(entry)}\n`);
  return entry;
}
