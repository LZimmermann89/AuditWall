#!/usr/bin/env node
/**
 * AuditWall — Checksummen erzeugen/prüfen (zero-dep)
 * ===================================================
 *
 * Erzeugt und prüft SHA-256-Checksummen im `sha256sum`-Format
 * (`SHASUMS256.txt`): pro Zeile `<64-hex>␣␣<relativer-pfad>`. Dient dazu,
 * Release-Artefakte (und beliebige Dateien) auf Unversehrtheit zu prüfen —
 * mit Node-Bordmitteln (node:crypto), ohne zusätzliches Werkzeug.
 *
 * Determinismus: die Einträge werden stabil nach Pfad sortiert; Pfade werden
 * mit POSIX-Trennern (`/`) geschrieben, damit die Datei plattformunabhängig
 * gleich ist.
 *
 * Aufruf:
 *   Erzeugen:
 *     node scripts/verify-checksums.mjs generate --dir <ordner> [--out <datei>]
 *     node scripts/verify-checksums.mjs generate <datei...> [--base <ordner>] [--out <datei>]
 *   Prüfen:
 *     node scripts/verify-checksums.mjs check [--file <SHASUMS256.txt>] [--base <ordner>]
 *
 *   --dir <ordner>   Alle regulären Dateien darunter rekursiv hashen
 *                    (Pfade relativ zu <ordner>; die Summen-Datei selbst wird
 *                    ausgelassen). Default-Ausgabe: <ordner>/SHASUMS256.txt
 *   --base <ordner>  Basis, zu der die Pfade relativ interpretiert werden
 *                    (Default: cwd bei generate; Ordner der --file bei check)
 *   --out <datei>    Ziel der Summen-Datei (Default: ./SHASUMS256.txt)
 *   --file <datei>   Zu prüfende Summen-Datei (Default: ./SHASUMS256.txt)
 *   --quiet          Nur Fehler ausgeben
 *
 * Exit-Codes: 0 = ok / alle Summen stimmen · 1 = Abweichung/fehlende Datei ·
 *             2 = Aufruf-/Eingabefehler.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const SUMS_DATEINAME = 'SHASUMS256.txt';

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

/** Sammelt rekursiv alle regulären Dateien unter `dir` (ohne Symlinks). */
function sammleDateien(dir) {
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
      if (eintrag.isDirectory()) stapel.push(voll);
      else if (eintrag.isFile()) out.push(voll);
    }
  }
  return out;
}

/** Serialisiert Einträge im sha256sum-Format (stabil nach Pfad sortiert). */
function serialisiere(eintraege) {
  return (
    [...eintraege]
      .sort((a, b) => (a.pfad < b.pfad ? -1 : a.pfad > b.pfad ? 1 : 0))
      .map((e) => `${e.hash}  ${e.pfad}`)
      .join('\n') + '\n'
  );
}

/** Parst eine SHASUMS256.txt (toleriert Text-/Binärmarker `*`). */
export function parseSumsDatei(text) {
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

function parseArgumente(argv) {
  const args = {
    modus: argv[0],
    dir: null,
    base: null,
    out: null,
    file: null,
    quiet: false,
    dateien: [],
  };
  for (let i = 1; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--dir') args.dir = argv[(i += 1)] ?? fehler('--dir benötigt einen Pfad.');
    else if (a === '--base') args.base = argv[(i += 1)] ?? fehler('--base benötigt einen Pfad.');
    else if (a === '--out') args.out = argv[(i += 1)] ?? fehler('--out benötigt einen Pfad.');
    else if (a === '--file') args.file = argv[(i += 1)] ?? fehler('--file benötigt einen Pfad.');
    else if (a === '--quiet') args.quiet = true;
    else if (a === '--help' || a === '-h') {
      process.stdout.write(
        'Aufruf: node scripts/verify-checksums.mjs generate --dir <ordner> [--out <datei>]\n' +
          '        node scripts/verify-checksums.mjs generate <datei...> [--base <ordner>] [--out <datei>]\n' +
          '        node scripts/verify-checksums.mjs check [--file <datei>] [--base <ordner>]\n',
      );
      process.exit(0);
    } else if (a.startsWith('--')) fehler(`Unbekannte Option »${a}«.`);
    else args.dateien.push(a);
  }
  return args;
}

function generate(args, log) {
  let base;
  let dateien;
  let outPfad;
  if (args.dir !== null) {
    base = path.resolve(args.dir);
    if (!existsSync(base) || !statSync(base).isDirectory()) {
      fehler(`--dir »${args.dir}« ist kein Verzeichnis.`);
    }
    outPfad = path.resolve(args.out ?? path.join(base, SUMS_DATEINAME));
    dateien = sammleDateien(base).filter((p) => path.resolve(p) !== outPfad);
  } else {
    if (args.dateien.length === 0) {
      fehler('generate benötigt entweder --dir <ordner> oder mindestens eine Datei.');
    }
    base = path.resolve(args.base ?? process.cwd());
    outPfad = path.resolve(args.out ?? path.join(process.cwd(), SUMS_DATEINAME));
    dateien = args.dateien.map((p) => path.resolve(base, p));
    for (const d of dateien) {
      if (!existsSync(d) || !statSync(d).isFile()) fehler(`Datei nicht gefunden: ${d}`);
    }
  }

  const eintraege = dateien.map((d) => ({ hash: sha256Datei(d), pfad: posixRel(base, d) }));
  writeFileSync(outPfad, serialisiere(eintraege));
  log(`Checksummen erzeugt: ${outPfad} (${eintraege.length} Datei(en)).`);
  return 0;
}

function check(args, log) {
  const filePfad = path.resolve(args.file ?? path.join(process.cwd(), SUMS_DATEINAME));
  if (!existsSync(filePfad)) fehler(`Summen-Datei nicht gefunden: ${filePfad}`);
  const base = path.resolve(args.base ?? path.dirname(filePfad));

  let eintraege;
  try {
    eintraege = parseSumsDatei(readFileSync(filePfad, 'utf8'));
  } catch (e) {
    fehler(String(e instanceof Error ? e.message : e));
  }
  if (eintraege.length === 0) fehler('Summen-Datei enthält keine Einträge.');

  let ok = 0;
  const probleme = [];
  for (const eintrag of eintraege) {
    const ziel = path.resolve(base, eintrag.pfad);
    if (!existsSync(ziel) || !statSync(ziel).isFile()) {
      probleme.push({ pfad: eintrag.pfad, status: 'FEHLT' });
      continue;
    }
    const ist = sha256Datei(ziel);
    if (ist === eintrag.hash) {
      ok += 1;
    } else {
      probleme.push({ pfad: eintrag.pfad, status: 'ABWEICHUNG', erwartet: eintrag.hash, ist });
    }
  }

  if (probleme.length === 0) {
    log(`Checksummen OK: ${ok} Datei(en) unverändert (${filePfad}).`);
    return 0;
  }
  process.stderr.write(
    `Checksummen-PRÜFUNG FEHLGESCHLAGEN: ${probleme.length} Problem(e), ${ok} ok:\n`,
  );
  for (const p of probleme) {
    process.stderr.write(
      `  - ${p.pfad}: ${p.status}` +
        (p.status === 'ABWEICHUNG'
          ? ` (erwartet ${p.erwartet.slice(0, 16)}…, ist ${p.ist.slice(0, 16)}…)`
          : '') +
        '\n',
    );
  }
  return 1;
}

function main() {
  const args = parseArgumente(process.argv.slice(2));
  const log = (msg) => {
    if (!args.quiet) process.stdout.write(`${msg}\n`);
  };
  if (args.modus === 'generate') {
    process.exit(generate(args, log));
  } else if (args.modus === 'check') {
    process.exit(check(args, log));
  } else {
    fehler(
      `Unbekannter Modus »${args.modus ?? '(keiner)'}«. Erwartet: generate | check. Siehe --help.`,
    );
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
