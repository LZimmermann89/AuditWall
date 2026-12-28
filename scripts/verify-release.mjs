#!/usr/bin/env node
/**
 * AuditWall: Release prüfen (Ed25519 über node:crypto)
 * ====================================================
 *
 * Prüft einen Ordner mit Release-Artefakten gegen `SHASUMS256.txt`,
 * `SHASUMS256.txt.sig` und `release-pubkey.pem`:
 *
 *   1. Ed25519-Signatur über die Bytes von `SHASUMS256.txt` mit dem Public Key
 *      prüfen (schlägt fehl, wenn die Summen-Datei manipuliert wurde).
 *   2. Optional: den Fingerprint des Public Keys gegen einen über
 *      einen zweiten Kanal erhaltenen Wert (`--expect-fingerprint`) abgleichen.
 *      Ohne diesen Abgleich belegt die Signatur nur, dass IRGENDWER mit dem
 *      passenden Schlüssel signiert hat.
 *   3. Jede in `SHASUMS256.txt` gelistete Datei per SHA-256 nachrechnen.
 *
 * Vollständig lokal/offline, Node-Bordmittel, keine neue Dependency. Die
 * Checksummen-Datei ist formatkompatibel zu `scripts/verify-checksums.mjs`.
 *
 * Aufruf:
 *   node scripts/verify-release.mjs --assets <ordner> [--pubkey <pem>]
 *                                   [--expect-fingerprint <sha256:…>] [--quiet]
 *
 *   --assets <ordner>          Ordner mit Artefakten + Signaturdateien (Pflicht).
 *   --pubkey <datei>           Public Key (Default: <ordner>/release-pubkey.pem).
 *   --expect-fingerprint <fp>  Erwarteter Schlüssel-Fingerprint.
 *                              Bei Abweichung schlägt die Prüfung fehl.
 *   --quiet                    Nur Fehler ausgeben.
 *
 * Exit-Codes: 0 = alles gültig · 1 = Signatur/Checksumme/Fingerprint ungültig ·
 *             2 = Aufruf-/Eingabefehler.
 *
 * Das Modul ist IMPORTIERBAR (Tests): {@link verifyDetached},
 * {@link fingerprintOfPublicKey}, {@link parseShasums}.
 */

import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const SHASUMS_DATEINAME = 'SHASUMS256.txt';
const SIGNATUR_DATEINAME = 'SHASUMS256.txt.sig';
const PUBKEY_DATEINAME = 'release-pubkey.pem';

function fehler(msg, code = 2) {
  process.stderr.write(`Fehler: ${msg}\n`);
  process.exit(code);
}

/** SHA-256 einer Datei als 64-stelliger Kleinbuchstaben-Hex-String. */
function sha256Datei(pfad) {
  return createHash('sha256').update(readFileSync(pfad)).digest('hex');
}

/** Prüft eine Ed25519-Detached-Signatur (Algorithmus null, Kurve im Schlüssel). */
export function verifyDetached(data, signature, publicKey) {
  return cryptoVerify(null, data, publicKey, signature);
}

/** Schlüssel-Fingerprint: SHA-256 über SPKI-DER, als `sha256:aa:bb:…`. */
export function fingerprintOfPublicKey(publicKey) {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const hex = createHash('sha256').update(der).digest('hex');
  const paare = hex.match(/.{2}/g) ?? [];
  return `sha256:${paare.join(':')}`;
}

/** Parst eine SHASUMS256.txt (toleriert Text-/Binärmarker `*`). */
export function parseShasums(text) {
  const eintraege = [];
  const zeilen = text.split('\n');
  for (let i = 0; i < zeilen.length; i += 1) {
    const zeile = zeilen[i];
    if (zeile.trim() === '') continue;
    const m = /^([0-9a-fA-F]{64})\s[ *](.+)$/.exec(zeile);
    if (m === null) {
      throw new Error(`SHASUMS256-Zeile ${i + 1} ist nicht im Format »<hash>  <pfad>«: ${zeile}`);
    }
    eintraege.push({ hash: m[1].toLowerCase(), pfad: m[2] });
  }
  return eintraege;
}

/** Normalisiert einen Fingerprint für den Vergleich (Kleinschreibung, ohne Leerraum). */
function normFingerprint(fp) {
  return fp.trim().toLowerCase().replaceAll(/\s+/g, '');
}

function parseArgumente(argv) {
  const args = { assets: null, pubkey: null, expect: null, quiet: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--assets') args.assets = argv[(i += 1)] ?? fehler('--assets benötigt einen Pfad.');
    else if (a === '--pubkey')
      args.pubkey = argv[(i += 1)] ?? fehler('--pubkey benötigt einen Pfad.');
    else if (a === '--expect-fingerprint') {
      args.expect = argv[(i += 1)] ?? fehler('--expect-fingerprint benötigt einen Wert.');
    } else if (a === '--quiet') args.quiet = true;
    else if (a === '--help' || a === '-h') {
      process.stdout.write(
        'Aufruf: node scripts/verify-release.mjs --assets <ordner> [--pubkey <pem>] ' +
          '[--expect-fingerprint <sha256:…>] [--quiet]\n',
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

  const shasumsPfad = path.join(assetsDir, SHASUMS_DATEINAME);
  const sigPfad = path.join(assetsDir, SIGNATUR_DATEINAME);
  const pubPfad =
    args.pubkey !== null ? path.resolve(args.pubkey) : path.join(assetsDir, PUBKEY_DATEINAME);
  for (const [name, pfad] of [
    [SHASUMS_DATEINAME, shasumsPfad],
    [SIGNATUR_DATEINAME, sigPfad],
    ['Public Key', pubPfad],
  ]) {
    if (!existsSync(pfad)) fehler(`${name} nicht gefunden: ${pfad}`);
  }

  let publicKey;
  try {
    publicKey = createPublicKey(readFileSync(pubPfad, 'utf8'));
  } catch (e) {
    fehler(`Public Key konnte nicht geladen werden: ${e instanceof Error ? e.message : e}`);
  }
  const fingerprint = fingerprintOfPublicKey(publicKey);
  log(`Schlüssel-Fingerprint: ${fingerprint}`);

  const probleme = [];

  // 1. Fingerprint gegen Erwartungswert abgleichen (Vertrauensanker).
  if (args.expect !== null) {
    if (normFingerprint(args.expect) !== normFingerprint(fingerprint)) {
      probleme.push(
        `Fingerprint-ABWEICHUNG: erwartet ${args.expect}, tatsächlich ${fingerprint}. ` +
          'Der Public Key ist NICHT der erwartete, die Prüfung bricht ab.',
      );
      // Ohne vertrauenswürdigen Schlüssel ist eine gültige Signatur wertlos.
      for (const p of probleme) process.stderr.write(`  - ${p}\n`);
      process.stderr.write('\nErgebnis: UNGÜLTIG. Der Schlüssel ist nicht der erwartete.\n');
      process.exit(1);
    }
    log('Fingerprint stimmt mit dem erwarteten Wert überein.');
  } else {
    log(
      'Hinweis: Ohne --expect-fingerprint belegt die Signatur nur, dass IRGENDWER mit dem ' +
        'passenden Schlüssel signiert hat. Gleich den Fingerprint über einen zweiten Kanal ab.',
    );
  }

  // 2. Signatur über SHASUMS256.txt prüfen.
  const shasumsBytes = readFileSync(shasumsPfad);
  let signatur;
  try {
    signatur = Buffer.from(readFileSync(sigPfad, 'utf8').trim(), 'base64');
  } catch (e) {
    fehler(`Signaturdatei konnte nicht gelesen werden: ${e instanceof Error ? e.message : e}`);
  }
  const signaturGueltig = verifyDetached(shasumsBytes, signatur, publicKey);
  if (signaturGueltig) {
    log('Signatur: gültig, SHASUMS256.txt ist unverändert und stammt vom Schlüssel.');
  } else {
    probleme.push('Signatur UNGÜLTIG: SHASUMS256.txt passt nicht zur Signatur (manipuliert?).');
  }

  // 3. Jede gelistete Datei per SHA-256 nachrechnen.
  let eintraege;
  try {
    eintraege = parseShasums(shasumsBytes.toString('utf8'));
  } catch (e) {
    fehler(String(e instanceof Error ? e.message : e));
  }
  if (eintraege.length === 0) fehler('SHASUMS256.txt enthält keine Einträge.');
  let ok = 0;
  for (const eintrag of eintraege) {
    const ziel = path.resolve(assetsDir, eintrag.pfad);
    if (!existsSync(ziel) || !statSync(ziel).isFile()) {
      probleme.push(`${eintrag.pfad}: FEHLT`);
      continue;
    }
    const ist = sha256Datei(ziel);
    if (ist === eintrag.hash) ok += 1;
    else
      probleme.push(
        `${eintrag.pfad}: ABWEICHUNG (erwartet ${eintrag.hash.slice(0, 16)}…, ist ${ist.slice(0, 16)}…)`,
      );
  }

  if (probleme.length === 0) {
    log(`Checksummen: gültig, ${ok} Artefakt(e) unverändert.`);
    log('');
    log('Ergebnis: GÜLTIG. Signatur, Checksummen und (falls geprüft) Fingerprint stimmen.');
    process.exit(0);
  }
  process.stderr.write(`\nProbleme (${probleme.length}):\n`);
  for (const p of probleme) process.stderr.write(`  - ${p}\n`);
  process.stderr.write('\nErgebnis: UNGÜLTIG. Mindestens eine Prüfung ist fehlgeschlagen.\n');
  process.exit(1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
