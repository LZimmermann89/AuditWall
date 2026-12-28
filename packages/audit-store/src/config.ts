/**
 * Globale Konfiguration von AuditWall unter `<root>/.auditwall/`.
 *
 * Dateien:
 *   - config.json       — {schema_version, redaction_mode (1|2|3, Default 2), workspace_default}
 *   - policy.json       eigene Einstellungen zum Regelwerk, anfangs leer
 *   - public-key.pem    — Ed25519-Public-Key (SPKI, PEM)
 *   - private-key.pem   — Ed25519-Private-Key (PKCS#8, PEM), Dateirechte 0600
 *
 * Der Audit-Root ist standardmäßig `~/AuditWall` und kann über die
 * Umgebungsvariable `AUDITWALL_HOME` überschrieben werden.
 *
 * Hier werden Schlüssel erzeugt und geladen. Signiert wird beim Export
 * (`@auditwall/export-pack`).
 */

import {
  createHash,
  generateKeyPairSync,
  createPrivateKey,
  createPublicKey,
  type KeyObject,
} from 'node:crypto';
import { chmodSync, existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';

import { SCHEMA_VERSION } from './schema.js';
import { ordnerAnlegen, writeDateiSicher } from './fs-guards.js';

/** Name des globalen Konfigurationsordners unterhalb des Audit-Roots. */
export const CONFIG_DIR_NAME = '.auditwall';

/** Redaktionsmodi: 1 = Minimal, 2 = Standard (Default), 3 = Vollbeleg. */
export const redactionModeSchema = z.union([z.literal(1), z.literal(2), z.literal(3)]);

/** Redaktionsmodus (1 = Minimal, 2 = Standard, 3 = Vollbeleg). */
export type RedactionMode = z.infer<typeof redactionModeSchema>;

/** Default-Redaktionsmodus (Redaction by default). */
export const DEFAULT_REDACTION_MODE: RedactionMode = 2;

/** Zod-Schema für `config.json`. */
export const configSchema = z.object({
  schema_version: z.literal(SCHEMA_VERSION),
  redaction_mode: redactionModeSchema,
  workspace_default: z.string().min(1, 'workspace_default darf nicht leer sein'),
});

/** Globale Konfiguration von AuditWall. */
export type AuditWallConfig = z.infer<typeof configSchema>;

/**
 * Ermittelt den Audit-Root: `AUDITWALL_HOME` (falls gesetzt und nicht leer),
 * sonst `~/AuditWall`.
 */
export function resolveAuditRoot(env: NodeJS.ProcessEnv = process.env): string {
  const override = env['AUDITWALL_HOME'];
  if (typeof override === 'string' && override.trim() !== '') {
    return path.resolve(override);
  }
  return path.join(os.homedir(), 'AuditWall');
}

/** Pfad des globalen Konfigurationsordners `<root>/.auditwall`. */
export function configDir(root: string = resolveAuditRoot()): string {
  return path.join(root, CONFIG_DIR_NAME);
}

/**
 * Ordner, die AuditWall selbst unter dem Audit-Root anlegt und die andere Benutzer des
 * Rechners öffnen können. Frühere Versionen legten sie mit den üblichen Leserechten an.
 * Der Root selbst zählt nicht dazu: `AUDITWALL_HOME` kann ein gemeinsamer Ordner sein.
 */
export function offeneAblageordner(root: string): string[] {
  let namen: string[];
  try {
    namen = readdirSync(root, { withFileTypes: true })
      .filter((eintrag) => eintrag.isDirectory())
      .map((eintrag) => eintrag.name);
  } catch {
    return [];
  }
  return namen
    .map((name) =>
      name === CONFIG_DIR_NAME || name === 'export'
        ? path.join(root, name)
        : path.join(root, name, 'sessions'),
    )
    .filter(istFuerAndereOffen);
}

function istFuerAndereOffen(ordner: string): boolean {
  try {
    // `lstat`: Einem Link folgen hieße, die Rechte eines fremden Ordners zu ändern.
    const status = lstatSync(ordner);
    return status.isDirectory() && (status.mode & 0o077) !== 0;
  } catch {
    // Kein Ordner von AuditWall oder nicht einsehbar.
    return false;
  }
}

/**
 * Nimmt anderen Benutzern den Zugriff auf die Ablage. Ist der Ordner zu, sind es auch
 * alle Akten darin. Was sich nicht ändern lässt, meldet `auditwall doctor`; die
 * Aufzeichnung läuft trotzdem weiter.
 */
export function schliesseAblage(root: string): void {
  if (process.platform === 'win32') return;
  for (const ordner of offeneAblageordner(root)) {
    try {
      chmodSync(ordner, 0o700);
    } catch {
      // Der Ordner gehört einem anderen Benutzer.
    }
  }
}

function configPath(root: string): string {
  return path.join(configDir(root), 'config.json');
}

function policyPath(root: string): string {
  return path.join(configDir(root), 'policy.json');
}

function publicKeyPath(root: string): string {
  return path.join(configDir(root), 'public-key.pem');
}

function privateKeyPath(root: string): string {
  return path.join(configDir(root), 'private-key.pem');
}

function writeJson(pfad: string, wert: unknown): void {
  writeDateiSicher(pfad, `${JSON.stringify(wert, null, 2)}\n`);
}

/** Ergebnis von `ensureKeyPair`. */
export interface KeyPairPaths {
  publicKeyPath: string;
  privateKeyPath: string;
  /** true, wenn das Schlüsselpaar in diesem Aufruf neu erzeugt wurde. */
  created: boolean;
}

/**
 * Erzeugt das Ed25519-Schlüsselpaar unter `<root>/.auditwall/`, falls es fehlt.
 * `private-key.pem` erhält restriktive Dateirechte (0600). Existierende
 * Schlüssel werden nie überschrieben.
 */
export function ensureKeyPair(root: string = resolveAuditRoot()): KeyPairPaths {
  ordnerAnlegen(configDir(root));
  const pubPfad = publicKeyPath(root);
  const privPfad = privateKeyPath(root);
  const pubVorhanden = existsSync(pubPfad);
  const privVorhanden = existsSync(privPfad);

  if (pubVorhanden && privVorhanden) {
    return { publicKeyPath: pubPfad, privateKeyPath: privPfad, created: false };
  }
  if (pubVorhanden !== privVorhanden) {
    throw new Error(
      'Schlüsselpaar ist inkonsistent: Es existiert nur einer von public-key.pem/private-key.pem. ' +
        'Bitte beide Dateien wiederherstellen oder beide entfernen, damit ein neues Paar erzeugt werden kann.',
    );
  }

  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  // format: 'pem' liefert stets einen String.
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' });
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  writeDateiSicher(pubPfad, publicPem);
  writeDateiSicher(privPfad, privatePem);
  // mode greift nur beim Anlegen — zur Sicherheit explizit nachziehen:
  chmodSync(privPfad, 0o600);
  return { publicKeyPath: pubPfad, privateKeyPath: privPfad, created: true };
}

/**
 * Stellt die globale Konfiguration sicher: legt `config.json` (Defaults:
 * redaction_mode 2, workspace_default "default"), `policy.json` (ohne
 * eigene Einstellungen) und das Ed25519-Schlüsselpaar an, falls sie fehlen.
 * Eine Ablage, die andere Benutzer lesen können, wird dabei geschlossen.
 * Liefert die geladene, validierte Konfiguration.
 */
export function ensureConfig(root: string = resolveAuditRoot()): AuditWallConfig {
  ordnerAnlegen(configDir(root));
  schliesseAblage(root);

  if (!existsSync(configPath(root))) {
    const defaults: AuditWallConfig = {
      schema_version: SCHEMA_VERSION,
      redaction_mode: DEFAULT_REDACTION_MODE,
      workspace_default: 'default',
    };
    writeJson(configPath(root), defaults);
  }

  if (!existsSync(policyPath(root))) {
    writeJson(policyPath(root), {
      schema_version: SCHEMA_VERSION,
      hinweis: 'Keine eigenen Einstellungen. Es gelten die Standardregeln.',
      rules: [],
    });
  }

  ensureKeyPair(root);
  return loadConfig(root);
}

/** Lädt und validiert `config.json`; wirft bei fehlender/ungültiger Datei einen deutschen Fehler. */
export function loadConfig(root: string = resolveAuditRoot()): AuditWallConfig {
  const pfad = configPath(root);
  if (!existsSync(pfad)) {
    throw new Error(
      `Konfiguration fehlt: ${pfad} existiert nicht. Bitte zuerst ensureConfig() ausführen.`,
    );
  }
  let roh: unknown;
  try {
    roh = JSON.parse(readFileSync(pfad, 'utf8'));
  } catch (fehler) {
    throw new Error(`Konfiguration ungültig: ${pfad} ist kein gültiges JSON (${String(fehler)}).`);
  }
  const ergebnis = configSchema.safeParse(roh);
  if (!ergebnis.success) {
    const details = ergebnis.error.issues
      .map((issue) => `${issue.path.join('.') || '(Wurzel)'}: ${issue.message}`)
      .join('; ');
    throw new Error(`Konfiguration ungültig: ${pfad}: ${details}`);
  }
  return ergebnis.data;
}

/**
 * SHA-256-Fingerprint eines Ed25519-Public-Keys über den SPKI-DER-Export,
 * formatiert als Hex-Paare mit Doppelpunkten (`sha256:ab:cd:…`). Genau dieser
 * Fingerprint ist der Vertrauensanker signierter Audit-Packs: Der Empfänger
 * gleicht ihn über einen ZWEITEN Kanal (out-of-band) mit dem Aussteller ab —
 * sonst könnte ein manipuliertes Pack einfach mit einem neuen Schlüssel neu
 * signiert werden (siehe README_AUDIT_PACK.md, „tamper-evident, nicht
 * tamper-proof").
 */
export function publicKeyFingerprint(publicKey: KeyObject): string {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const hex = createHash('sha256').update(der).digest('hex');
  const paare = hex.match(/.{2}/g) ?? [];
  return `sha256:${paare.join(':')}`;
}

/** Lädt den Ed25519-Public-Key als `KeyObject`. */
export function loadPublicKey(root: string = resolveAuditRoot()): KeyObject {
  const pfad = publicKeyPath(root);
  if (!existsSync(pfad)) {
    throw new Error(
      `Public Key fehlt: ${pfad} existiert nicht. Bitte zuerst ensureKeyPair() ausführen.`,
    );
  }
  return createPublicKey(readFileSync(pfad, 'utf8'));
}

/** Lädt den Ed25519-Private-Key als `KeyObject`. */
export function loadPrivateKey(root: string = resolveAuditRoot()): KeyObject {
  const pfad = privateKeyPath(root);
  if (!existsSync(pfad)) {
    throw new Error(
      `Private Key fehlt: ${pfad} existiert nicht. Bitte zuerst ensureKeyPair() ausführen.`,
    );
  }
  return createPrivateKey(readFileSync(pfad, 'utf8'));
}
