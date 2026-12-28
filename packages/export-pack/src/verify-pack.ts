/**
 * Autarke Prüfung eines exportierten Audit-Packs.
 *
 * `verifyAuditPack(zipBytes)` entpackt das Pack IN DEN SPEICHER (kein Entpacken
 * auf die Platte) und prüft in dieser Reihenfolge:
 *   1. **Hash-Kette** über \`events.jsonl\`/\`hash-chain.jsonl\`
 *      ({@link verifyChainFiles}),
 *   2. die im \`manifest.json\` verankerten **Datei-Hashes** gegen die
 *      Pack-Inhalte ({@link verifyManifestFileHashes}),
 *   3. die **Ed25519-Signatur** \`manifest.sig\` über die kanonischen Bytes von
 *      \`manifest.json\` gegen \`public-key.pem\` (aus dem Pack ODER extern
 *      übergeben).
 *
 * Funktioniert AUTARK auf einem fremden Rechner — es genügen das Pack und der
 * öffentliche Schlüssel. Der Schlüssel-Fingerprint wird prominent geliefert,
 * damit er out-of-band abgeglichen werden kann (siehe README_AUDIT_PACK.md).
 */

import { createPublicKey, verify as cryptoVerify, type KeyObject } from 'node:crypto';
import path from 'node:path';

import {
  canonicalJson,
  publicKeyFingerprint,
  sessionManifestSchema,
  verifyChainFiles,
  type SessionManifest,
  type VerifyChainResult,
} from '@auditwall/audit-store';
import { RAW_VAULT_SUBDIR } from '@auditwall/redactor';

import { MANIFEST_SIG_FILENAME, PUBLIC_KEY_FILENAME, README_FILENAME } from './audit-pack.js';
import { verifyManifestFileHashes, type ManifestHashCheck } from './manifest-hashes.js';
import { readZipToMap } from './zip-reader.js';

const MANIFEST_FILE = 'manifest.json';

/** `evidence/snapshots/raw-vault` als POSIX-Pfad (Archiv-Trenner ist immer '/'). */
const RAW_VAULT_POSIX = RAW_VAULT_SUBDIR.split(path.sep).join('/');

/**
 * Bekannte Begleitdateien eines Packs, die NICHT über `manifest.files`
 * verankert sind (bzw. sich nicht selbst hashen können): das Manifest selbst,
 * seine Signatur, der mitgelieferte Public Key und die Empfänger-Anleitung.
 * Alles andere im Pack MUSS bei einer finalisierten Session durch das signierte
 * Manifest gedeckt sein (siehe {@link verifyAuditPack}).
 */
const COMPANION_FILES: readonly string[] = [
  MANIFEST_FILE,
  MANIFEST_SIG_FILENAME,
  PUBLIC_KEY_FILENAME,
  README_FILENAME,
];

/** Woher der öffentliche Schlüssel für die Signaturprüfung stammt. */
export type KeySource = 'pack' | 'extern' | 'fehlt';

/** Ergebnis der Signaturprüfung. */
export interface SignatureCheck {
  /** true, wenn die Prüfung überhaupt durchgeführt werden konnte. */
  checked: boolean;
  /** true, wenn die Signatur zum Manifest und Schlüssel passt. */
  valid: boolean;
  /** Herkunft des Schlüssels. */
  keySource: KeySource;
  /** Fingerprint des verwendeten Schlüssels (falls vorhanden). */
  fingerprint?: string;
  /** Deutsche Begründung bei Fehlschlag. */
  reason?: string;
}

/** Gesamtergebnis von {@link verifyAuditPack}. */
export interface VerifyPackResult {
  /** true nur, wenn Kette, Datei-Hashes UND Signatur gültig sind. */
  valid: boolean;
  /** Ergebnis der Hash-Kettenprüfung. */
  chain: VerifyChainResult;
  /** Ergebnis der Manifest-Datei-Hash-Prüfung (oder ein Fehler). */
  manifestHashes: ManifestHashCheck | { error: string };
  /** Ergebnis der Signaturprüfung. */
  signature: SignatureCheck;
  /**
   * Pack-Einträge, die NICHT durch das signierte Manifest gedeckt sind
   * (weder `manifest.files` noch bekannte Begleitdatei noch Rohdaten-Tresor).
   * Bei einer finalisierten Session macht schon ein einziger solcher Eintrag
   * das Pack UNGÜLTIG (fail-closed gegen eingeschleuste/„zusätzliche" Belege).
   */
  unanchored: string[];
  /**
   * Nicht-fatale, aber wichtige Hinweise (z. B.: offene, nicht versiegelte
   * Session — Trailing-Events entfernbar, Belege nicht per Datei-Hash gedeckt).
   */
  warnings: string[];
  /** Fingerprint des Signaturschlüssels (prominent, out-of-band abzugleichen). */
  fingerprint?: string;
  /** Erste Bruchstelle in Prüfreihenfolge (nur bei `valid === false`). */
  reason?: string;
}

/** Optionen für {@link verifyAuditPack}. */
export interface VerifyPackOptions {
  /** Extern übergebener Public Key (PEM) — hat Vorrang vor dem Pack-Schlüssel. */
  publicKeyPem?: string;
}

function ladePublicKey(
  map: Map<string, Buffer>,
  options: VerifyPackOptions,
): { key: KeyObject; source: KeySource } | { error: string; source: KeySource } {
  if (options.publicKeyPem !== undefined) {
    try {
      return { key: createPublicKey(options.publicKeyPem), source: 'extern' };
    } catch (fehler) {
      return {
        error: `übergebener Schlüssel ist ungültig: ${fehler instanceof Error ? fehler.message : String(fehler)}`,
        source: 'extern',
      };
    }
  }
  const pem = map.get(PUBLIC_KEY_FILENAME);
  if (pem === undefined) {
    return {
      error: `${PUBLIC_KEY_FILENAME} fehlt im Pack und es wurde kein Schlüssel via --key übergeben`,
      source: 'fehlt',
    };
  }
  try {
    return { key: createPublicKey(pem.toString('utf8')), source: 'pack' };
  } catch (fehler) {
    return {
      error: `${PUBLIC_KEY_FILENAME} im Pack ist ungültig: ${fehler instanceof Error ? fehler.message : String(fehler)}`,
      source: 'pack',
    };
  }
}

function pruefeSignatur(map: Map<string, Buffer>, options: VerifyPackOptions): SignatureCheck {
  const keyErgebnis = ladePublicKey(map, options);
  if ('error' in keyErgebnis) {
    return {
      checked: false,
      valid: false,
      keySource: keyErgebnis.source,
      reason: keyErgebnis.error,
    };
  }
  const fingerprint = publicKeyFingerprint(keyErgebnis.key);

  const manifestBytes = map.get(MANIFEST_FILE);
  if (manifestBytes === undefined) {
    return {
      checked: false,
      valid: false,
      keySource: keyErgebnis.source,
      fingerprint,
      reason: `${MANIFEST_FILE} fehlt im Pack: Signatur kann nicht geprüft werden`,
    };
  }
  const sigBytes = map.get(MANIFEST_SIG_FILENAME);
  if (sigBytes === undefined) {
    return {
      checked: false,
      valid: false,
      keySource: keyErgebnis.source,
      fingerprint,
      reason: `${MANIFEST_SIG_FILENAME} fehlt im Pack: Signatur kann nicht geprüft werden`,
    };
  }

  let manifestRoh: unknown;
  try {
    manifestRoh = JSON.parse(manifestBytes.toString('utf8'));
  } catch {
    return {
      checked: true,
      valid: false,
      keySource: keyErgebnis.source,
      fingerprint,
      reason: `${MANIFEST_FILE} ist kein gültiges JSON`,
    };
  }
  const daten = Buffer.from(canonicalJson(manifestRoh), 'utf8');
  const signatur = Buffer.from(sigBytes.toString('utf8').trim(), 'base64');

  let gueltig = false;
  try {
    gueltig = cryptoVerify(null, daten, keyErgebnis.key, signatur);
  } catch (fehler) {
    return {
      checked: true,
      valid: false,
      keySource: keyErgebnis.source,
      fingerprint,
      reason: `Signaturprüfung fehlgeschlagen: ${fehler instanceof Error ? fehler.message : String(fehler)}`,
    };
  }
  return {
    checked: true,
    valid: gueltig,
    keySource: keyErgebnis.source,
    fingerprint,
    ...(gueltig
      ? {}
      : {
          reason:
            'Ed25519-Signatur passt nicht zu manifest.json und public-key.pem: ' +
            'Manifest verändert oder mit anderem Schlüssel signiert',
        }),
  };
}

/**
 * Prüft ein Audit-Pack vollständig. `zipBytes` sind die Rohbytes der
 * `.zip`-Datei. Wirft nur bei kaputtem/gefährlichem Archiv (Zip-Slip/Zip-Bomb/
 * kaputte Offsets); inhaltliche Fehlschläge stehen im Ergebnis.
 */
export function verifyAuditPack(
  zipBytes: Uint8Array,
  options: VerifyPackOptions = {},
): VerifyPackResult {
  return verifyAuditPackFromMap(readZipToMap(zipBytes), options);
}

/**
 * Wie {@link verifyAuditPack}, aber über eine BEREITS entpackte Archiv-Map
 * (Archiv-Pfad → Bytes). Für Aufrufer, die das Archiv ohnehin schon einmal
 * entpackt haben (z. B. die Team-Aggregation) — so wird jedes Pack nur EINMAL
 * dekomprimiert und CRC-geprüft statt zweimal. Diese Funktion wirft NICHT: das
 * riskante Entpacken (Zip-Slip/Zip-Bomb) hat der Aufrufer bereits erledigt;
 * inhaltliche Fehlschläge stehen wie gehabt im Ergebnis.
 */
export function verifyAuditPackFromMap(
  map: Map<string, Buffer>,
  options: VerifyPackOptions = {},
): VerifyPackResult {
  const read = (name: string): Buffer | null => map.get(name) ?? null;

  // 1. Hash-Kette.
  const chain = verifyChainFiles(read);

  // 2. Manifest-Datei-Hashes.
  let manifestHashes: ManifestHashCheck | { error: string };
  let parsedManifest: SessionManifest | null = null;
  const manifestBytes = map.get(MANIFEST_FILE);
  if (manifestBytes === undefined) {
    manifestHashes = { error: `${MANIFEST_FILE} fehlt im Pack` };
  } else {
    try {
      const ergebnis = sessionManifestSchema.safeParse(JSON.parse(manifestBytes.toString('utf8')));
      parsedManifest = ergebnis.success ? ergebnis.data : null;
    } catch {
      parsedManifest = null;
    }
    manifestHashes =
      parsedManifest === null
        ? { error: `${MANIFEST_FILE} ist ungültig oder nicht lesbar` }
        : verifyManifestFileHashes(parsedManifest, read);
  }

  // 2b. Fail-closed-Enumeration (tamper-evident): Bei einer
  // FINALISIERTEN (versiegelten) Session MUSS jeder Pack-Eintrag durch das
  // signierte manifest.json gedeckt sein — entweder als verankerter Datei-Hash
  // (manifest.files, inkl. der Belege unter evidence/) oder als bekannte
  // Begleitdatei. Jeder darüber hinausgehende Eintrag (z. B. eine eingeschleuste
  // evidence/command-output/fake.txt) macht das Pack UNGÜLTIG. Ohne diese
  // Enumeration blieben „hinzugefügte" (nicht gelistete) Belege unerkannt.
  const unanchored: string[] = [];
  const warnings: string[] = [];
  const finalisiert = !('error' in manifestHashes) && manifestHashes.finalized === true;
  if (finalisiert && parsedManifest !== null) {
    const gedeckt = new Set<string>(Object.keys(parsedManifest.files));
    for (const begleit of COMPANION_FILES) {
      gedeckt.add(begleit);
    }
    for (const name of map.keys()) {
      if (gedeckt.has(name)) {
        continue;
      }
      // Rohdaten-Tresor (nur beim bestätigten Rohdaten-Export vorhanden) ist
      // NICHT per Datei-Hash verankert (verschlüsselt) — erlaubt.
      if (name === RAW_VAULT_POSIX || name.startsWith(`${RAW_VAULT_POSIX}/`)) {
        continue;
      }
      unanchored.push(name);
    }
    unanchored.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  } else if (parsedManifest !== null && parsedManifest.finalized_at === null) {
    // Offene (nicht versiegelte) Session: es gibt KEINEN signierten Längenanker
    // und KEINE verankerten Datei-Hashes. Ehrlich als Warnung ausweisen
    // — sonst läse ein Empfänger „GÜLTIG" als Vollständigkeits-
    // und Beleg-Integritätszusage, die für offene Sessions nicht gilt.
    warnings.push(
      'Offene (nicht finalisierte) Session: Es gibt keinen signierten Längenanker und keine ' +
        'verankerten Datei-Hashes. Die letzten Events lassen sich unbemerkt ' +
        'entfernen, und Änderungen an Belegen unter evidence/ fallen NICHT auf. ' +
        'Nur eine finalisierte (versiegelte) Session deckt auch ' +
        'die Belege ab.',
    );
  }

  // 3. Signatur.
  const signature = pruefeSignatur(map, options);

  // Gesamturteil + erste Bruchstelle in Prüfreihenfolge.
  let reason: string | undefined;
  if (!chain.valid) {
    reason = `Hash-Kette ungültig: ${chain.reason ?? 'unbekannt'}`;
  } else if ('error' in manifestHashes) {
    reason = `Manifest-Datei-Hashes: ${manifestHashes.error}`;
  } else if (manifestHashes.mismatches.length > 0) {
    reason = `Manifest-Datei-Hashes: ${manifestHashes.mismatches.join('; ')}`;
  } else if (unanchored.length > 0) {
    reason =
      'Nicht verankerte Pack-Einträge (nicht durch das signierte Manifest gedeckt): ' +
      unanchored.join(', ');
  } else if (!signature.checked || !signature.valid) {
    reason = `Signatur: ${signature.reason ?? 'ungültig'}`;
  }

  const valid =
    chain.valid &&
    !('error' in manifestHashes) &&
    manifestHashes.mismatches.length === 0 &&
    unanchored.length === 0 &&
    signature.checked &&
    signature.valid;

  const result: VerifyPackResult = {
    valid,
    chain,
    manifestHashes,
    signature,
    unanchored,
    warnings,
  };
  if (signature.fingerprint !== undefined) {
    result.fingerprint = signature.fingerprint;
  }
  if (reason !== undefined) {
    result.reason = reason;
  }
  return result;
}
