/**
 * config-hash.ts — stabiler Hash der installierten auditwall-Aider-Konfiguration.
 *
 * Wie bei den Hooks (hook-settings.ts, audit-store): Der Wert wird als sekundärer
 * Nachweis in `manifest.hook_config_hash` geführt und belegt, mit
 * WELCHER Konfiguration eine Aider-Session aufgezeichnet wurde. Gehasht wird
 * ausschließlich der AuditWall-EIGENE, markierte Block der `.aider.conf.yml` —
 * fremde Zeilen/Keys fließen NICHT ein, damit der Wert unabhängig von
 * unbeteiligten Änderungen stabil bleibt.
 *
 * Da Aider KEINE Hooks kennt (siehe hooks-installer.ts), sind die „Einträge" hier
 * die verwalteten Config-Keys (analytics-log/analytics/llm-history-file) — nicht
 * Hook-Kommandos. Der `kind: 'aider'`-Anteil trennt den Hashraum von
 * Claude/Codex.
 *
 * Format des Rückgabewerts: `sha256:<64 Hex-Zeichen>`.
 */

import { createHash } from 'node:crypto';

import { canonicalJson } from '@auditwall/audit-store';

import { AIDER_MANAGED_KEYS, DEFAULT_AIDER_MARKER, aiderBlockMarkers } from './hooks-installer.js';

/** Ein einzelner, normalisierter auditwall-Aider-Config-Eintrag (Grundlage des Hashes). */
export interface AiderConfigEntry {
  /** Verwalteter Aider-Config-Key, z. B. `analytics-log`. */
  key: string;
  /** Roher Wert (rechts vom Doppelpunkt, getrimmt). */
  value: string;
}

/** Optionen für {@link computeAiderConfigHash} / {@link extractAuditWallAiderEntries}. */
export interface AiderConfigHashOptions {
  /** Erkennungsmarker (Default: {@link DEFAULT_AIDER_MARKER}). */
  marker?: string;
}

/**
 * Extrahiert die verwalteten Config-Einträge AUS DEM markierten Block eines
 * `.aider.conf.yml`-Textes, deterministisch nach Key sortiert. Zeilen außerhalb
 * des Blocks werden ignoriert.
 */
export function extractAuditWallAiderEntries(
  text: unknown,
  options: AiderConfigHashOptions = {},
): AiderConfigEntry[] {
  const marker = options.marker ?? DEFAULT_AIDER_MARKER;
  const entries: AiderConfigEntry[] = [];
  if (typeof text !== 'string') {
    return entries;
  }
  const { begin, end } = aiderBlockMarkers(marker);
  const lines = text.split('\n');

  let inside = false;
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (trimmed === begin.trim()) {
      inside = true;
      continue;
    }
    if (trimmed === end.trim()) {
      inside = false;
      continue;
    }
    if (!inside) {
      continue;
    }
    const idx = trimmed.indexOf(':');
    if (idx <= 0) {
      continue;
    }
    const key = trimmed.slice(0, idx).trim();
    if (!(AIDER_MANAGED_KEYS as readonly string[]).includes(key)) {
      continue;
    }
    const value = trimmed.slice(idx + 1).trim();
    entries.push({ key, value });
  }

  entries.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return entries;
}

/**
 * Berechnet den stabilen SHA-256-Hash der installierten auditwall-Aider-
 * Konfiguration. Ist kein Block installiert, wird der Hash der leeren
 * Eintragsliste geliefert (weiterhin ein stabiler, definierter Wert).
 */
export function computeAiderConfigHash(
  text: unknown,
  options: AiderConfigHashOptions = {},
): string {
  const marker = options.marker ?? DEFAULT_AIDER_MARKER;
  const entries = extractAuditWallAiderEntries(text, { marker });
  const canonical = canonicalJson({ version: 1, kind: 'aider', marker, entries });
  const hex = createHash('sha256').update(canonical, 'utf8').digest('hex');
  return `sha256:${hex}`;
}
