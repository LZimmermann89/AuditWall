/**
 * Die drei Redaktionsmodi von AuditWall:
 *
 * - Modus 1 `minimal`: Metadaten-Projektion — Pfad-Metadaten
 *   (`file_path`, `path`, `notebook_path`, `file_paths`) bleiben erhalten
 *   (zusätzlich Secret-gescannt), Zahlen/Wahrheitswerte nur unter bekannten
 *   Metadaten-Schlüsseln (`exit_code`, `duration_ms`, …); alle übrigen
 *   Inhalte werden durch `[NICHT ERFASST: Redaktionsmodus 1]` ersetzt.
 * - Modus 2 `standard` (Default): Alle Inhaltsfelder durchlaufen den
 *   Secret-Scanner; Funde werden durch `[REDACTED:<pattern-id>]` ersetzt.
 *   Rohwerte werden niemals zurückgegeben oder gespeichert.
 * - Modus 3 `vollbeleg`: Wie Modus 2 für den redigierten Teil; zusätzlich
 *   wird ein lokal verschlüsselter Rohdaten-Blob (AES-256-GCM, Schlüssel
 *   per scrypt aus einer lokalen Passphrase) erzeugt, der unter
 *   `evidence/snapshots/raw-vault/` abgelegt werden kann.
 *
 * Redaction by default — Modus 2 ist der Default.
 */

import { redactValue, type RedactionFinding } from './redact.js';
import { encryptRaw, type VaultBlob } from './vault.js';

/** Die drei Redaktionsmodi */
export const REDACTION_MODES = ['minimal', 'standard', 'vollbeleg'] as const;

/** Ein gültiger Redaktionsmodus. */
export type RedactionMode = (typeof REDACTION_MODES)[number];

/**
 * Standard-Redaktionsmodus von AuditWall.
 * Redaction by default — Rohdaten werden nie unredigiert gespeichert.
 */
export const DEFAULT_REDACTION_MODE: RedactionMode = 'standard';

/** Platzhalter, der in Modus 1 (Minimal) sämtliche Inhalte ersetzt. */
export const MODE_1_PLACEHOLDER = '[NICHT ERFASST: Redaktionsmodus 1]';

/** Type Guard: Ist `value` ein gültiger Redaktionsmodus? */
export function isRedactionMode(value: unknown): value is RedactionMode {
  return typeof value === 'string' && (REDACTION_MODES as readonly string[]).includes(value);
}

/** Optionen für {@link applyRedactionMode}. */
export interface ApplyRedactionModeOptions {
  /**
   * Lokale Passphrase für den Rohdaten-Vault.
   * Nur in Modus 3 (`vollbeleg`) erforderlich — und dort Pflicht.
   */
  passphrase?: string;
}

/** Ergebnis von {@link applyRedactionMode}. */
export interface RedactionModeResult {
  /** Der angewendete Modus. */
  mode: RedactionMode;
  /** Redigierte Inhalte — niemals Rohwerte. */
  redacted: unknown;
  /**
   * Funde des Secret-Scanners. In Modus 1 stammen Funde ausschließlich aus
   * den erhaltenen Metadaten (Pfad-Felder, Objekt-Schlüssel) — alle übrigen
   * Inhalte werden gar nicht erst erfasst.
   */
  findings: RedactionFinding[];
  /**
   * Nur Modus 3: verschlüsselter Rohdaten-Blob (AES-256-GCM).
   * Enthält die JSON-serialisierten Originaldaten — ausschließlich verschlüsselt.
   */
  rawVault?: VaultBlob;
}

/**
 * Wendet einen Redaktionsmodus auf beliebige Inhalte (Text oder
 * JSON-artige Struktur) an.
 *
 * - `minimal`: Metadaten-Projektion (siehe oben); Funde entstehen nur aus
 *   erhaltenen Metadaten (Pfad-Felder, Objekt-Schlüssel)
 * - `standard`: Secret-Scan + Ersetzung, Rohwerte werden verworfen
 * - `vollbeleg`: wie `standard`, zusätzlich `rawVault` (verschlüsselt);
 *   ohne Passphrase wird mit deutscher Fehlermeldung abgebrochen
 */
export function applyRedactionMode(
  content: unknown,
  mode: RedactionMode = DEFAULT_REDACTION_MODE,
  options: ApplyRedactionModeOptions = {},
): RedactionModeResult {
  if (!isRedactionMode(mode)) {
    throw new Error(
      `Unbekannter Redaktionsmodus: ${String(mode)}. Gültig sind: ${REDACTION_MODES.join(', ')}.`,
    );
  }

  if (mode === 'minimal') {
    const { redacted, findings } = redactValue(content, 'minimal');
    return { mode, redacted, findings };
  }

  const { redacted, findings } = redactValue(content, 'standard');

  if (mode === 'standard') {
    return { mode, redacted, findings };
  }

  // Modus 3 — Vollbeleg: Rohdaten nur verschlüsselt, niemals im Klartext.
  const passphrase = options.passphrase;
  if (passphrase === undefined || passphrase.length === 0) {
    throw new Error(
      'Redaktionsmodus 3 (Vollbeleg) benötigt eine lokale Passphrase für den Rohdaten-Vault. ' +
        'Ohne Passphrase werden keine Rohdaten erfasst.',
    );
  }
  const rawVault = encryptRaw(JSON.stringify(content === undefined ? null : content), passphrase);
  return { mode, redacted, findings, rawVault };
}
