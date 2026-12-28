#!/usr/bin/env node
/**
 * AuditWall — SBOM-Generator (zero-dep, CycloneDX 1.5)
 * =====================================================
 *
 * Erzeugt eine CycloneDX-1.5-Software-Bill-of-Materials (SBOM) NUR aus
 * `package-lock.json` — mit Node-Bordmitteln (node:crypto, node:fs), OHNE ein
 * zusätzliches Werkzeug (kein cyclonedx-Paket).
 *
 * Erfasst werden ALLE im Lockfile aufgelösten Pakete (direkte UND transitive)
 * inkl. Version und — soweit im Lockfile ermittelbar — Lizenz. Die
 * Workspace-Pakete (`packages/*`) sind als erstklassige Komponenten enthalten;
 * ihre Symlink-Duplikate (`node_modules/@auditwall/*`, `link:true`) werden
 * NICHT doppelt gezählt.
 *
 * DETERMINISMUS (für reproduzierbare Belege):
 *   - stabile Sortierung aller Komponenten (name, dann version, dann purl),
 *   - KEIN Date.now()/keine Zeitstempel im Dokument,
 *   - keine zufällige serialNumber,
 *   - feste 2-Leerzeichen-JSON-Serialisierung mit abschließendem Zeilenumbruch.
 * Gleiches Lockfile ⇒ bytegleiche SBOM ⇒ gleicher SBOM-Hash.
 *
 * Aufruf:
 *   node scripts/generate-sbom.mjs [--lockfile <pfad>] [--out <pfad>]
 *                                  [--print-hash] [--quiet]
 *
 *   --lockfile <pfad>  package-lock.json (Default: Repo-Wurzel)
 *   --out <pfad>       Zieldatei (Default: <Repo-Wurzel>/sbom.cdx.json)
 *   --print-hash       NUR den SBOM-Hash (sha256:<hex>) auf stdout ausgeben
 *   --quiet            keine Fortschrittsmeldungen (nur Fehler)
 *
 * Exit-Codes: 0 = ok, 2 = Aufruf-/Eingabefehler.
 *
 * Das Modul ist auch IMPORTIERBAR (Tests): {@link buildSbomDocument},
 * {@link serializeSbom}, {@link computeSbomHash}. Beim direkten Ausführen läuft
 * {@link main}.
 */

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

/** CycloneDX-Spezifikationsversion, die dieses Skript erzeugt. */
export const CYCLONEDX_SPEC_VERSION = '1.5';

const REPO_WURZEL = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Extrahiert den Paketnamen (inkl. `@scope/`) aus einem Lockfile-Schlüssel
 * (einem node_modules-/Workspace-Pfad). Für verschachtelte Installationen zählt
 * der Teil hinter dem LETZTEN `node_modules/`.
 */
export function paketNameAusPfad(key, entry) {
  if (typeof entry?.name === 'string' && entry.name.length > 0) {
    return entry.name;
  }
  const idx = key.lastIndexOf('node_modules/');
  const rest = idx === -1 ? key : key.slice(idx + 'node_modules/'.length);
  return rest;
}

/** Baut einen Package-URL (purl) im npm-Schema, scope-korrekt prozent-kodiert. */
export function bauePurl(name, version) {
  if (name.startsWith('@')) {
    const slash = name.indexOf('/');
    if (slash !== -1) {
      const scope = name.slice(0, slash); // inkl. führendem @
      const rest = name.slice(slash + 1);
      return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(rest)}@${version}`;
    }
  }
  return `pkg:npm/${encodeURIComponent(name)}@${version}`;
}

/**
 * Normalisiert das `license`-Feld eines Lockfile-Eintrags in ein
 * CycloneDX-`licenses`-Array. Ein einfacher SPDX-artiger Bezeichner wird als
 * `license.id` geführt, alles andere als `license.name`. Nicht
 * ermittelbare Lizenzen liefern `undefined` (das Feld entfällt dann).
 */
export function baueLizenzen(license) {
  const werte = [];
  const einzeln = (wert) => {
    if (typeof wert === 'string' && wert.trim() !== '') {
      werte.push(wert.trim());
    } else if (wert && typeof wert === 'object' && typeof wert.type === 'string') {
      werte.push(wert.type.trim());
    }
  };
  if (Array.isArray(license)) {
    license.forEach(einzeln);
  } else {
    einzeln(license);
  }
  if (werte.length === 0) {
    return undefined;
  }
  const spdxArtig = /^[A-Za-z0-9.+-]+$/;
  return werte.map((wert) =>
    spdxArtig.test(wert) ? { license: { id: wert } } : { license: { name: wert } },
  );
}

/** Ein Lockfile-Eintrag → CycloneDX-Komponente (oder null, wenn zu überspringen). */
function eintragZuKomponente(key, entry) {
  if (key === '' || entry?.link === true) {
    return null; // Wurzelprojekt bzw. Workspace-Symlink (Dubletten) auslassen.
  }
  const version = typeof entry?.version === 'string' ? entry.version : '';
  if (version === '') {
    return null;
  }
  const name = paketNameAusPfad(key, entry);
  const purl = bauePurl(name, version);
  const komponente = {
    type: 'library',
    'bom-ref': purl,
    name,
    version,
    purl,
  };
  const lizenzen = baueLizenzen(entry?.license);
  if (lizenzen !== undefined) {
    komponente.licenses = lizenzen;
  }
  return komponente;
}

/** Stabile Komponentenordnung: name → version → purl (deterministisch). */
function vergleicheKomponenten(a, b) {
  if (a.name !== b.name) return a.name < b.name ? -1 : 1;
  if (a.version !== b.version) return a.version < b.version ? -1 : 1;
  if (a.purl !== b.purl) return a.purl < b.purl ? -1 : 1;
  return 0;
}

/**
 * Dedupliziert Komponenten anhand ihrer purl. Da `bom-ref === purl` gesetzt
 * wird und gleiche purl (name@version) DASSELBE logische Paket bezeichnet,
 * darf ein solches Paket nicht mehrfach als eigene Komponente erscheinen —
 * sonst kollidieren die bom-ref-Werte und die SBOM verletzt die
 * CycloneDX-1.5-Regel »jede bom-ref MUSS BOM-weit eindeutig sein«. Solche
 * Dubletten sind bei blockiertem npm-Hoisting real (identische Version an
 * mehreren node_modules-Pfaden).
 *
 * Die Eingabe MUSS bereits sortiert sein (die Map bewahrt die
 * Einfüge-Reihenfolge ⇒ Ausgabe bleibt sortiert und byte-deterministisch).
 * Bei Dubletten wird die erste Komponente behalten; fehlt ihr die
 * Lizenzangabe und liefert eine Dublette eine, wird diese best-effort
 * übernommen (deterministisch, da Reihenfolge fixiert).
 */
function deduplizierePurl(komponenten) {
  const gesehen = new Map();
  for (const k of komponenten) {
    const vorhanden = gesehen.get(k.purl);
    if (vorhanden === undefined) {
      gesehen.set(k.purl, k);
    } else if (vorhanden.licenses === undefined && k.licenses !== undefined) {
      vorhanden.licenses = k.licenses;
    }
  }
  return [...gesehen.values()];
}

/**
 * Baut das vollständige, deterministische CycloneDX-1.5-Dokument aus dem
 * geparsten Lockfile-Objekt. Enthält KEINEN Zeitstempel und KEINE zufällige
 * serialNumber (siehe Modulkopf).
 */
export function buildSbomDocument(lock, toolVersion = '0.1.0') {
  const pakete = lock?.packages;
  if (typeof pakete !== 'object' || pakete === null) {
    throw new Error(
      'package-lock.json enthält kein »packages«-Objekt (erwartet wird lockfileVersion 2 oder 3).',
    );
  }
  const wurzel = pakete[''] ?? {};
  const wurzelName = typeof wurzel.name === 'string' ? wurzel.name : (lock.name ?? 'unbekannt');
  const wurzelVersion =
    typeof wurzel.version === 'string' ? wurzel.version : (lock.version ?? '0.0.0');
  const wurzelPurl = bauePurl(wurzelName, wurzelVersion);

  const komponenten = [];
  for (const [key, entry] of Object.entries(pakete)) {
    const komponente = eintragZuKomponente(key, entry);
    if (komponente !== null) {
      komponenten.push(komponente);
    }
  }
  komponenten.sort(vergleicheKomponenten);
  const eindeutig = deduplizierePurl(komponenten);

  return {
    bomFormat: 'CycloneDX',
    specVersion: CYCLONEDX_SPEC_VERSION,
    version: 1,
    metadata: {
      // KEIN timestamp: das Dokument muss byte-deterministisch bleiben.
      tools: [
        {
          vendor: 'AuditWall',
          name: 'generate-sbom',
          version: toolVersion,
        },
      ],
      component: {
        type: 'application',
        'bom-ref': wurzelPurl,
        name: wurzelName,
        version: wurzelVersion,
        purl: wurzelPurl,
      },
    },
    components: eindeutig,
  };
}

/** Serialisiert die SBOM byte-deterministisch (2 Leerzeichen + Schluss-Newline). */
export function serializeSbom(doc) {
  return `${JSON.stringify(doc, null, 2)}\n`;
}

/** SHA-256-Hash über die serialisierte SBOM als `sha256:<hex>`. */
export function computeSbomHash(serialized) {
  return `sha256:${createHash('sha256').update(serialized, 'utf8').digest('hex')}`;
}

function parseArgumente(argv) {
  const ergebnis = {
    lockfile: path.join(REPO_WURZEL, 'package-lock.json'),
    out: path.join(REPO_WURZEL, 'sbom.cdx.json'),
    printHash: false,
    quiet: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--lockfile') {
      ergebnis.lockfile = argv[(i += 1)] ?? '';
    } else if (arg === '--out') {
      ergebnis.out = argv[(i += 1)] ?? '';
    } else if (arg === '--print-hash') {
      ergebnis.printHash = true;
    } else if (arg === '--quiet') {
      ergebnis.quiet = true;
    } else if (arg === '--help' || arg === '-h') {
      process.stdout.write(
        'Aufruf: node scripts/generate-sbom.mjs [--lockfile <pfad>] [--out <pfad>] [--print-hash] [--quiet]\n',
      );
      process.exit(0);
    } else {
      process.stderr.write(`Fehler: Unbekanntes Argument »${arg}«. Siehe --help.\n`);
      process.exit(2);
    }
    if (ergebnis.lockfile === '' || ergebnis.out === '') {
      process.stderr.write('Fehler: --lockfile/--out benötigen einen Pfad als Argument.\n');
      process.exit(2);
    }
  }
  return ergebnis;
}

/** Liest die eigene Werkzeug-Version aus der Repo-package.json (best-effort). */
function ermittleToolVersion() {
  try {
    const roh = JSON.parse(readFileSync(path.join(REPO_WURZEL, 'package.json'), 'utf8'));
    return typeof roh.version === 'string' ? roh.version : '0.1.0';
  } catch {
    return '0.1.0';
  }
}

function main() {
  const args = parseArgumente(process.argv.slice(2));
  let lock;
  try {
    lock = JSON.parse(readFileSync(args.lockfile, 'utf8'));
  } catch (fehler) {
    process.stderr.write(
      `Fehler: package-lock.json konnte nicht gelesen/geparst werden (${args.lockfile}): ${String(fehler)}\n`,
    );
    process.exit(2);
  }

  let serialized;
  let doc;
  try {
    doc = buildSbomDocument(lock, ermittleToolVersion());
    serialized = serializeSbom(doc);
  } catch (fehler) {
    process.stderr.write(`Fehler: SBOM konnte nicht erzeugt werden: ${String(fehler)}\n`);
    process.exit(2);
  }
  const hash = computeSbomHash(serialized);

  try {
    writeFileSync(args.out, serialized);
  } catch (fehler) {
    process.stderr.write(
      `Fehler: SBOM konnte nicht geschrieben werden (${args.out}): ${String(fehler)}\n`,
    );
    process.exit(2);
  }

  if (args.printHash) {
    process.stdout.write(`${hash}\n`);
    return;
  }
  if (!args.quiet) {
    process.stdout.write(
      `SBOM erzeugt: ${args.out}\n` +
        `  CycloneDX ${doc.specVersion} · ${doc.components.length} Komponente(n)\n` +
        `  SBOM-Hash: ${hash}\n`,
    );
  }
}

// Nur ausführen, wenn direkt gestartet (nicht beim Import in Tests).
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
