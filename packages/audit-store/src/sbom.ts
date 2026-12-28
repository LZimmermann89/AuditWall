/**
 * SBOM-Hash-Auflösung (sekundärer Nachweis).
 *
 * Die SBOM (`sbom.cdx.json`) wird bei jedem Build von `scripts/generate-sbom.mjs`
 * erzeugt (CycloneDX 1.5, deterministisch). Dieser Helfer liefert ihren
 * SHA-256-Hash im Format `sha256:<hex>` — genau dieselbe Byte-Grundlage, die der
 * Generator ausgibt, sodass Manifest-Feld (`manifest.json.sbom_hash`) und
 * Beleg-Ansicht denselben Wert zeigen.
 *
 * Ist keine SBOM-Datei auffindbar, wird `null` geliefert. Die Quelle wird
 * NIE erraten — sie kommt ausschließlich aus einem übergebenen Pfad oder der
 * Umgebungsvariable `AUDITWALL_SBOM_FILE`. Damit bleibt das Verhalten in Tests
 * deterministisch (kein impliziter Verzeichnis-Scan, der versehentlich eine
 * erzeugte SBOM aus dem Repo aufgreift).
 *
 * Rein lokal, Node-Bordmittel (node:crypto/node:fs) — kein Netzwerk.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

/** Umgebungsvariable, die auf die SBOM-Datei zeigt (optionaler Override). */
export const SBOM_FILE_ENV = 'AUDITWALL_SBOM_FILE';

/** SHA-256-Hash beliebiger Bytes als `sha256:<hex>`. */
export function sbomHashOf(bytes: Buffer | string): string {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

/** Optionen für {@link resolveSbomHash}. */
export interface ResolveSbomHashOptions {
  /** Expliziter Pfad zur SBOM-Datei (gewinnt vor der Umgebungsvariable). */
  file?: string | null;
  /** Umgebung (Default: `process.env`), aus der `AUDITWALL_SBOM_FILE` gelesen wird. */
  env?: NodeJS.ProcessEnv | undefined;
}

/**
 * Liefert den SBOM-Hash (`sha256:<hex>`) oder `null`, wenn keine SBOM-Datei
 * angegeben/lesbar ist. Kandidat ist `options.file` bzw. `AUDITWALL_SBOM_FILE`.
 * Wirft nie — ein fehlender/kaputter Pfad ergibt `null`.
 */
export function resolveSbomHash(options: ResolveSbomHashOptions = {}): string | null {
  const env = options.env ?? process.env;
  const kandidat =
    typeof options.file === 'string' && options.file.trim() !== ''
      ? options.file
      : (env[SBOM_FILE_ENV] ?? '').trim() || null;
  if (kandidat === null) {
    return null;
  }
  try {
    return sbomHashOf(readFileSync(kandidat));
  } catch {
    return null;
  }
}
