#!/usr/bin/env node
/**
 * AuditWall: Release signieren (Ed25519 über node:crypto)
 * =======================================================
 *
 * Erzeugt für einen Ordner mit Release-Artefakten (Tarball, SBOM, …):
 *
 *   1. `SHASUMS256.txt`      — SHA-256-Checksummen aller Artefakte im
 *                              `sha256sum`-Format (stabil sortiert, POSIX-Pfade),
 *                              exakt kompatibel zu `scripts/verify-checksums.mjs`.
 *   2. `SHASUMS256.txt.sig`  — Ed25519-Detached-Signatur (base64) über die
 *                              KANONISCHEN Bytes von `SHASUMS256.txt`.
 *   3. `release-pubkey.pem`  — der zugehörige Public Key (SPKI/PEM), damit der
 *                              Empfänger die Signatur prüfen kann.
 *
 * Der Signaturweg nutzt DIESELBE Krypto wie das Audit-Pack (Ed25519/RFC 8032,
 * deterministisch) und nur Bordmittel von Node, lokal und offline. Der
 * Schlüssel-Fingerprint ist der SHA-256 über den SPKI-DER-Export (identisch zur
 * Pack-Logik). Der Empfänger MUSS ihn über einen zweiten Kanal abgleichen.
 *
 * WICHTIG: Der private Release-Schlüssel liegt nicht im Repo. Der Maintainer
 * verwahrt ihn getrennt und offline und übergibt ihn via `--key`. Für Tests
 * und Trockenläufe erzeugt `--gen-key` ein EPHEMERES Dummy-Schlüsselpaar im
 * Ausgabeordner — dieses ist ausdrücklich NICHT für echte Releases geeignet.
 *
 * Aufruf:
 *   node scripts/sign-release.mjs --assets <ordner> [--key <private-key.pem>]
 *                                 [--out <ordner>] [--gen-key] [--quiet]
 *
 *   --assets <ordner>   Ordner mit den zu signierenden Release-Artefakten (Pflicht).
 *   --key <datei>       Privater Ed25519-Schlüssel (PKCS#8, PEM). Ohne --gen-key Pflicht.
 *   --out <ordner>      Zielordner für SHASUMS256.txt/.sig/Public-Key (Default: --assets).
 *   --gen-key           NUR Test/Trockenlauf: erzeugt ein Dummy-Ed25519-Paar
 *                       (test-private-key.pem + release-pubkey.pem) im --out-Ordner.
 *   --quiet             Nur Fehler ausgeben.
 *
 * Exit-Codes: 0 = ok · 2 = Aufruf-/Eingabefehler.
 *
 * Das Modul ist IMPORTIERBAR (Tests): {@link collectAssetFiles},
 * {@link buildShasums}, {@link signDetached}, {@link fingerprintOfPublicKey}.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
} from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync, chmodSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

/** Namen der Signatur-Begleitdateien — sie werden nie mitsigniert. */
export const SHASUMS_DATEINAME = 'SHASUMS256.txt';
export const SIGNATUR_DATEINAME = 'SHASUMS256.txt.sig';
export const PUBKEY_DATEINAME = 'release-pubkey.pem';
export const TEST_PRIVKEY_DATEINAME = 'test-private-key.pem';

/** Diese Dateien gehören NICHT in die Checksummen (sie beschreiben sie). */
const AUSGESCHLOSSEN = new Set([SHASUMS_DATEINAME, SIGNATUR_DATEINAME, PUBKEY_DATEINAME]);

function fehler(msg, code = 2) {
  process.stderr.write(`Fehler: ${msg}\n`);
  process.exit(code);
}

/** SHA-256 einer Datei als 64-stelliger Kleinbuchstaben-Hex-String. */
function sha256Datei(pfad) {
  return createHash('sha256').update(readFileSync(pfad)).digest('hex');
}

/** POSIX-Relativpfad (mit `/`), damit die Summen-Datei plattformgleich ist. */
function posixRel(base, ziel) {
  return path.relative(base, ziel).split(path.sep).join('/');
}

/**
 * Sammelt rekursiv alle regulären Dateien unter `dir` (ohne Symlinks) und ohne
 * die Signatur-Begleitdateien selbst. Liefert absolute Pfade.
 */
export function collectAssetFiles(dir) {
  const out = [];
  const stapel = [dir];
  while (stapel.length > 0) {
    const aktuell = stapel.pop();
    let eintraege;
    try {
      eintraege = readdirSync(aktuell, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const eintrag of eintraege) {
      const voll = path.join(aktuell, eintrag.name);
      if (eintrag.isSymbolicLink()) continue;
      if (eintrag.isDirectory()) {
        stapel.push(voll);
      } else if (eintrag.isFile()) {
        const rel = posixRel(dir, voll);
        if (AUSGESCHLOSSEN.has(rel) || rel === TEST_PRIVKEY_DATEINAME) continue;
        out.push(voll);
      }
    }
  }
  return out;
}

/**
 * Baut den Inhalt von `SHASUMS256.txt` (stabil nach Pfad sortiert, POSIX-Pfade,
 * abschließender Zeilenumbruch) über die Dateien relativ zu `baseDir`.
 */
export function buildShasums(dateien, baseDir) {
  return (
    dateien
      .map((d) => ({ hash: sha256Datei(d), pfad: posixRel(baseDir, d) }))
      .sort((a, b) => (a.pfad < b.pfad ? -1 : a.pfad > b.pfad ? 1 : 0))
      .map((e) => `${e.hash}  ${e.pfad}`)
      .join('\n') + '\n'
  );
}

/** Signiert `data` mit einem Ed25519-Private-Key (Algorithmus null, Kurve im Schlüssel). */
export function signDetached(data, privateKey) {
  return cryptoSign(null, data, privateKey);
}

/**
 * Schlüssel-Fingerprint: SHA-256 über den SPKI-DER-Export des Public Keys,
 * formatiert als `sha256:aa:bb:…`. Identisch zur Audit-Pack-Fingerprint-Logik
 * (über einen zweiten Kanal abzugleichen).
 */
export function fingerprintOfPublicKey(publicKey) {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const hex = createHash('sha256').update(der).digest('hex');
  const paare = hex.match(/.{2}/g) ?? [];
  return `sha256:${paare.join(':')}`;
}

function parseArgumente(argv) {
  const args = { assets: null, key: null, out: null, genKey: false, quiet: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--assets') args.assets = argv[(i += 1)] ?? fehler('--assets benötigt einen Pfad.');
    else if (a === '--key') args.key = argv[(i += 1)] ?? fehler('--key benötigt einen Pfad.');
    else if (a === '--out') args.out = argv[(i += 1)] ?? fehler('--out benötigt einen Pfad.');
    else if (a === '--gen-key') args.genKey = true;
    else if (a === '--quiet') args.quiet = true;
    else if (a === '--help' || a === '-h') {
      process.stdout.write(
        'Aufruf: node scripts/sign-release.mjs --assets <ordner> [--key <priv.pem>] ' +
          '[--out <ordner>] [--gen-key] [--quiet]\n',
      );
      process.exit(0);
    } else fehler(`Unbekannte Option »${a}«.`);
  }
  return args;
}

function main() {
  const args = parseArgumente(process.argv.slice(2));
  const log = (msg) => {
    if (!args.quiet) process.stdout.write(`${msg}\n`);
  };
  if (args.assets === null) fehler('--assets <ordner> ist Pflicht.');
  const assetsDir = path.resolve(args.assets);
  if (!existsSync(assetsDir) || !statSync(assetsDir).isDirectory()) {
    fehler(`--assets »${args.assets}« ist kein Verzeichnis.`);
  }
  const outDir = path.resolve(args.out ?? assetsDir);
  if (!existsSync(outDir) || !statSync(outDir).isDirectory()) {
    fehler(`--out »${outDir}« ist kein Verzeichnis.`);
  }

  // Schlüssel bereitstellen: entweder Dummy erzeugen (--gen-key) oder laden (--key).
  let privateKey;
  let publicKey;
  if (args.genKey) {
    const paar = generateKeyPairSync('ed25519');
    privateKey = paar.privateKey;
    publicKey = paar.publicKey;
    const privPfad = path.join(outDir, TEST_PRIVKEY_DATEINAME);
    writeFileSync(privPfad, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    chmodSync(privPfad, 0o600);
    log(
      'WARNUNG: --gen-key hat ein EPHEMERES Dummy-Schlüsselpaar erzeugt ' +
        `(${privPfad}). Es ist NUR für Tests und Trockenläufe, NIEMALS für echte Releases.`,
    );
  } else {
    if (args.key === null) {
      fehler(
        'Kein Schlüssel: --key <private-key.pem> angeben (echter Release) ODER --gen-key ' +
          '(nur Test/Trockenlauf). Der Release-Schlüssel liegt nicht im Repo.',
      );
    }
    const keyPfad = path.resolve(args.key);
    if (!existsSync(keyPfad)) fehler(`Privater Schlüssel nicht gefunden: ${keyPfad}`);
    try {
      privateKey = createPrivateKey(readFileSync(keyPfad, 'utf8'));
    } catch (e) {
      fehler(
        `Privater Schlüssel konnte nicht geladen werden: ${e instanceof Error ? e.message : e}`,
      );
    }
    publicKey = createPublicKey(privateKey);
  }

  // Public Key ablegen (Empfänger-Komfort; Vertrauen NUR über Fingerprint).
  const pubPfad = path.join(outDir, PUBKEY_DATEINAME);
  writeFileSync(pubPfad, publicKey.export({ type: 'spki', format: 'pem' }));

  // Checksummen über alle Artefakte erzeugen und schreiben.
  const dateien = collectAssetFiles(assetsDir);
  if (dateien.length === 0) fehler(`Keine Artefakte in »${assetsDir}« gefunden.`);
  const shasums = buildShasums(dateien, assetsDir);
  const shasumsPfad = path.join(outDir, SHASUMS_DATEINAME);
  writeFileSync(shasumsPfad, shasums);

  // Detached-Signatur über die Bytes von SHASUMS256.txt.
  const signatur = signDetached(Buffer.from(shasums, 'utf8'), privateKey);
  const sigPfad = path.join(outDir, SIGNATUR_DATEINAME);
  writeFileSync(sigPfad, `${signatur.toString('base64')}\n`);

  const fingerprint = fingerprintOfPublicKey(publicKey);
  log(`Checksummen erzeugt: ${shasumsPfad} (${dateien.length} Artefakt(e)).`);
  log(`Signatur erzeugt:    ${sigPfad} (Ed25519, detached, base64).`);
  log(`Public Key:          ${pubPfad}`);
  log('');
  log(`Schlüssel-Fingerprint: ${fingerprint}`);
  log(
    'Diesen Fingerprint über einen ZWEITEN, unabhängigen Kanal veröffentlichen. ' +
      'Empfänger prüfen: node scripts/verify-release.mjs --assets <ordner> ' +
      '--expect-fingerprint <fingerprint>',
  );
  log('Alles lokal erzeugt. Es wurden keine Daten übertragen.');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
