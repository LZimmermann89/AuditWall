/**
 * Audit-Pack-Erzeugung — vollständig lokal, offline, zero-dep.
 *
 * `buildAuditPack(sessionDir)` erzeugt aus einem Session-Ordner ein
 * deterministisches ZIP des Audit-Packs. Der verschlüsselte Rohdaten-
 * Tresor `evidence/snapshots/raw-vault/` (siehe `RAW_VAULT_SUBDIR`) wird beim
 * STANDARD-Export HART AUSGESCHLOSSEN und nur beim ausdrücklich bestätigten
 * Rohdaten-Export (`includeRaw`) mitgenommen (Redaction by default).
 *
 * `manifest.sig` ist die Ed25519-Signatur über die KANONISCHEN Bytes von
 * `manifest.json` (siehe `canonicalJson`), erzeugt mit dem lokalen privaten
 * Schlüssel. Die Signatur ist deterministisch (Ed25519/RFC 8032), sodass zwei
 * Läufe byte-identische Packs liefern.
 *
 * Grenze: tamper-EVIDENT, nicht tamper-proof. Die
 * Signatur belegt nur, dass WER-AUCH-IMMER den passenden privaten Schlüssel
 * hält signiert hat — der Empfänger MUSS den Schlüssel-Fingerprint über einen
 * ZWEITEN Kanal (out-of-band) abgleichen (siehe README_AUDIT_PACK.md).
 */

import { sign as cryptoSign, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

import {
  SESSION_FILES,
  canonicalJson,
  configDir,
  loadPrivateKey,
  loadPublicKey,
  loadSessionManifest,
  publicKeyFingerprint,
  renderSessionMd,
  resolveAuditRoot,
  type SessionManifest,
} from '@auditwall/audit-store';
import { RAW_VAULT_SUBDIR } from '@auditwall/redactor';

import { buildReadme } from './readme-template.js';
import { buildZip, type ZipEntryInput } from './zip-writer.js';

/** Dateiname des exportierten Audit-Packs. */
export const AUDIT_PACK_FILENAME = 'auditwall-audit-pack.zip';

/** Archiv-Dateiname der Ed25519-Signatur (base64 der Signaturbytes). */
export const MANIFEST_SIG_FILENAME = 'manifest.sig';

/** Archiv-Dateiname des mitgelieferten Public Keys (Empfänger-Komfort). */
export const PUBLIC_KEY_FILENAME = 'public-key.pem';

/** Archiv-Dateiname der Empfänger-Anleitung. */
export const README_FILENAME = 'README_AUDIT_PACK.md';

/** `evidence/snapshots/raw-vault` als POSIX-Pfad (Archiv-Trenner ist immer '/'). */
const RAW_VAULT_POSIX = RAW_VAULT_SUBDIR.split(path.sep).join('/');

/** Session-Dateien der ersten Ebene, die (falls vorhanden) ins Pack gehören. */
const TOP_LEVEL_FILES: readonly string[] = [
  SESSION_FILES.manifest,
  SESSION_FILES.sessionMd,
  SESSION_FILES.events,
  SESSION_FILES.hashChain,
  SESSION_FILES.redactions,
  SESSION_FILES.policyDecisions,
];

/** Optionen für {@link buildAuditPack}. */
export interface BuildAuditPackOptions {
  /** Audit-Root für Schlüssel/Public-Key (Default: AUDITWALL_HOME bzw. ~/AuditWall). */
  root?: string;
  /**
   * Rohdaten-Tresor einbeziehen? Default `false` (redigierter Standard-Export).
   * `true` NUR beim ausdrücklich bestätigten Rohdaten-Export — die
   * verschlüsselten Blobs verlassen dann das Gerät (Offline-Brute-Force-Risiko
   * gegen die lokale Passphrase).
   */
  includeRaw?: boolean;
}

/** Ergebnis von {@link buildAuditPack}. */
export interface BuildAuditPackResult {
  /** Die fertigen ZIP-Bytes. */
  zipBytes: Buffer;
  /** Archiv-Pfade im Pack (sortiert), zur Anzeige/Prüfung. */
  entries: string[];
  /** true, wenn der Rohdaten-Tresor mitgenommen wurde. */
  rawVaultIncluded: boolean;
  /** Fingerprint des Signaturschlüssels (out-of-band abzugleichen). */
  fingerprint: string;
  /** Geladenes, validiertes Manifest der Session. */
  manifest: SessionManifest;
}

/** Sammelt rekursiv alle Dateien unterhalb von `dir` als POSIX-Archiv-Pfade. */
function walkFiles(baseDir: string, relPosix: string, out: ZipEntryInput[]): void {
  const absDir = path.join(baseDir, ...relPosix.split('/').filter((s) => s !== ''));
  if (!existsSync(absDir)) {
    return;
  }
  const eintraege = readdirSync(absDir, { withFileTypes: true }).sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );
  for (const eintrag of eintraege) {
    const kindPosix = relPosix === '' ? eintrag.name : `${relPosix}/${eintrag.name}`;
    if (eintrag.isDirectory()) {
      walkFiles(baseDir, kindPosix, out);
    } else if (eintrag.isFile()) {
      out.push({
        path: kindPosix,
        bytes: readFileSync(path.join(baseDir, ...kindPosix.split('/'))),
      });
    }
    // Symlinks/Sonderdateien werden NICHT ins Pack aufgenommen.
  }
}

/**
 * Signiert `data` mit einem Ed25519-Schlüssel (Algorithmus muss `null` sein,
 * die Kurve steckt im Schlüssel) und liefert die Signaturbytes.
 */
function signEd25519(data: Buffer, privateKey: KeyObject): Buffer {
  return cryptoSign(null, data, privateKey);
}

/**
 * Baut das Audit-Pack einer Session (siehe Modulkopf). Wirft einen klaren
 * deutschen Fehler, wenn der private Schlüssel fehlt.
 */
export function buildAuditPack(
  sessionDir: string,
  options: BuildAuditPackOptions = {},
): BuildAuditPackResult {
  const root = options.root ?? resolveAuditRoot();
  const includeRaw = options.includeRaw === true;

  // Manifest laden (validiert) — bindet u. a. session_id an die Kette.
  const manifest = loadSessionManifest(sessionDir);

  // Privaten Schlüssel laden — ohne ihn kann nicht signiert werden.
  let privateKey: KeyObject;
  try {
    privateKey = loadPrivateKey(root);
  } catch (fehler) {
    throw new Error(
      'Audit-Pack kann nicht signiert werden: der private Ed25519-Schlüssel fehlt. ' +
        `Erwartet unter ${configDir(root)}/private-key.pem. ` +
        'Bitte AuditWall auf diesem Rechner initialisieren (»auditwall doctor«), ' +
        'damit ein Schlüsselpaar erzeugt wird. ' +
        `(Ursprünglicher Fehler: ${fehler instanceof Error ? fehler.message : String(fehler)})`,
    );
  }
  const publicKey = loadPublicKey(root);
  const fingerprint = publicKeyFingerprint(publicKey);

  // Signatur über die KANONISCHEN Bytes des Manifests (formatunabhängig).
  const manifestPfad = path.join(sessionDir, SESSION_FILES.manifest);
  const manifestRoh: unknown = JSON.parse(readFileSync(manifestPfad, 'utf8'));
  const kanonisch = Buffer.from(canonicalJson(manifestRoh), 'utf8');
  const signatur = signEd25519(kanonisch, privateKey);

  const entries: ZipEntryInput[] = [];

  // 1. Session-Dateien der ersten Ebene (falls vorhanden).
  for (const datei of TOP_LEVEL_FILES) {
    if (datei === SESSION_FILES.sessionMd && manifest.finalized_at === null) {
      entries.push({ path: datei, bytes: Buffer.from(renderSessionMd(sessionDir), 'utf8') });
      continue;
    }
    const pfad = path.join(sessionDir, datei);
    if (existsSync(pfad)) {
      entries.push({ path: datei, bytes: readFileSync(pfad) });
    }
  }

  // 2. evidence/** — rekursiv, Rohdaten-Tresor je nach includeRaw.
  const evidenz: ZipEntryInput[] = [];
  walkFiles(sessionDir, 'evidence', evidenz);
  for (const eintrag of evidenz) {
    const istRawVault =
      eintrag.path === RAW_VAULT_POSIX || eintrag.path.startsWith(`${RAW_VAULT_POSIX}/`);
    if (istRawVault && !includeRaw) {
      continue; // HART ausgeschlossen beim redigierten Standard-Export.
    }
    entries.push(eintrag);
  }

  // 3. Erzeugte Begleitdateien.
  entries.push({
    path: MANIFEST_SIG_FILENAME,
    bytes: Buffer.from(signatur.toString('base64'), 'utf8'),
  });
  entries.push({ path: README_FILENAME, bytes: Buffer.from(buildReadme(fingerprint), 'utf8') });
  const pubPemPfad = path.join(configDir(root), PUBLIC_KEY_FILENAME);
  if (existsSync(pubPemPfad)) {
    entries.push({ path: PUBLIC_KEY_FILENAME, bytes: readFileSync(pubPemPfad) });
  }

  const zipBytes = buildZip(entries);
  const archivPfade = [...entries.map((e) => e.path)].sort((a, b) =>
    Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')),
  );

  return {
    zipBytes,
    entries: archivPfade,
    rawVaultIncluded: includeRaw && evidenz.some((e) => e.path.startsWith(`${RAW_VAULT_POSIX}/`)),
    fingerprint,
    manifest,
  };
}
