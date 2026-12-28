#!/usr/bin/env node
/**
 * AuditWall: Free-Forever-Guard (CI)
 * ==================================
 *
 * Prüft den Runtime-/Source-Code dieses Repos auf Muster, die den neun
 * Free-Forever-Garantien aus FREE_FOREVER.md widersprechen:
 *
 *   1. Kein Code für Lizenzschlüssel            → Muster-ID `lizenzschluessel`
 *   2. Kein Account-Login                       → Muster-ID `account-login`
 *   3. Kein Telemetrie-SDK                      → Muster-ID `telemetrie-sdk`
 *   4. Kein externer Analytics-Endpunkt         → Muster-ID `analytics-endpunkt`
 *   5. Kein Feature-Flag nach Plan/Stufe        → Muster-ID `plan-gate`
 *   6. Keine Seat-Zählung                       → Muster-ID `seat-zaehlung`
 *   7. Keine Usage-Limits                       → Muster-ID `usage-limit`
 *   8. Keine „trial expired“-Logik              → Muster-ID `trial-logik`
 *   9. Keine versteckten Update-/Phone-Home-    → Muster-ID `phone-home`
 *      Requests (HTTP-URLs in Runtime-Code)
 *
 * Ergänzend zu Punkt 5:
 *      Kein Billing-/Zahlungsanbieter-Code      → Muster-ID `billing-anbieter`
 *
 * Gescannt werden ausschließlich Runtime-/Source-Pfade:
 *   src/**, hooks/**, scripts/**, install/**, packages/<name>/src/**
 * Nicht gescannt werden: node_modules, dist, docs, tests, .github,
 * .git, coverage, build, out sowie alle *.md-Dateien und Testdateien
 * (*.test.ts u. ä. — Tests sind kein Runtime-Code und prüfen die Muster
 * teilweise selbst gezielt mit Fixtures).
 *
 * Selbst-Ausnahmen (fest verdrahtet, damit die Musterdefinitionen dieses
 * Guards sich nicht selbst melden):
 *   - scripts/assert-no-paid-gates.mjs (dieses Skript)
 *   - scripts/paid-gates-allowlist.json (die Allowlist)
 *
 * Begründete Fehlalarme werden über scripts/paid-gates-allowlist.json
 * unterdrückt (Pfad + Muster-ID + Pflicht-Begründung, siehe dort).
 *
 * Aufruf:
 *   node scripts/assert-no-paid-gates.mjs [--root <pfad>] [--json]
 *
 *   --root <pfad>  Wurzelverzeichnis, das gescannt wird
 *                  (Default: Repo-Wurzel, d. h. der Ordner über scripts/)
 *   --json         Maschinenlesbare Ausgabe (nur JSON auf stdout)
 *
 * Exit-Codes:
 *   0 = keine Verstöße
 *   1 = Verstöße gefunden
 *   2 = Aufruf-/Konfigurationsfehler
 *
 * Hinweise zur Methodik:
 * - Die Muster 1–8 werden auf jede Zeile angewendet, auch in Kommentaren
 *   und Strings (streng; begründete Fälle, z. B. erklärende UI-Texte,
 *   stehen in der Allowlist).
 * - Die URL-Muster 2 und 9 ignorieren Kommentare (Zeilen- und
 *   Blockkommentare, heuristisch erkannt), damit z. B. Spezifikations-Links
 *   in Kommentaren erlaubt bleiben. In ausgeführtem Code ist jede
 *   http(s)-URL verboten (fetch/axios/net.request auf externe Ziele o. ä.).
 * - Reine Namensraum-Bezeichner (W3C-/JSON-Schema-URLs), die nie abgerufen
 *   werden, sind technisch ausgenommen (siehe TECHNISCHE_URL_AUSNAHMEN).
 * - Das ist ein Heuristik-Guard, kein Parser. Er macht die Free-Forever-
 *   Absicht prüfbar; der manuelle Review bleibt Pflicht.
 */

import { existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

// ---------------------------------------------------------------------------
// Musterliste: {id, punkt, beschreibung, regex, hinweis, nurCode, urlMuster}
//   nurCode   = true → Kommentaranteile werden vor der Prüfung entfernt
//   urlMuster = true → Treffer sind URLs; TECHNISCHE_URL_AUSNAHMEN gelten
// ---------------------------------------------------------------------------

const MUSTER = [
  {
    id: 'lizenzschluessel',
    punkt: 1,
    beschreibung: 'Lizenzschlüssel-/Aktivierungscode',
    regex: /licen[cs]e[_-]?key|activation[_-]?key/i,
    nurCode: false,
    urlMuster: false,
    hinweis: 'AuditWall kennt keine Lizenzschlüssel und keine Aktivierung (FREE_FOREVER.md).',
  },
  {
    id: 'account-login',
    punkt: 2,
    beschreibung: 'URL zu einem Auth-/Login-Endpunkt',
    regex:
      /https?:\/\/[^\s"'`<>)\]]*?\b(?:login|signup|sign[_-]?in|oauth|auth[_-]?token)\b[^\s"'`<>)\]]*/i,
    nurCode: true,
    urlMuster: true,
    hinweis:
      'AuditWall kennt keine Accounts: kein Login, kein Signup, kein OAuth, keine Auth-Token-Endpunkte.',
  },
  {
    id: 'telemetrie-sdk',
    punkt: 3,
    beschreibung: 'Telemetrie-SDK oder bekannter Telemetrie-Anbieter',
    regex: /telemetry|\b(?:segment|amplitude|mixpanel|posthog|sentry)\b/i,
    nurCode: false,
    urlMuster: false,
    hinweis:
      'Keinerlei Telemetrie, auch nicht „anonymisiert“ oder opt-out. Begründete Fehlalarme (z. B. das Wort „segment“ als Pfad-Segment) gehören mit Begründung in die Allowlist.',
  },
  {
    id: 'analytics-endpunkt',
    punkt: 4,
    beschreibung: 'Analytics-/Tracking-Code',
    regex: /analytics|track(?:ing)?[_-]?event/i,
    nurCode: false,
    urlMuster: false,
    hinweis: 'Keine Nutzungsanalyse, kein Event-Tracking, weder lokal aggregiert noch extern.',
  },
  {
    id: 'plan-gate',
    punkt: 5,
    beschreibung: 'Feature-Gate nach Plan/Stufe (paid/pro/tier/premium)',
    regex: /\b(?:paid[_-]?plan|pro[_-]?plan|tier[_-]?check|premium)\b|feature[_-]?flag.*?plan/i,
    nurCode: false,
    urlMuster: false,
    hinweis:
      'Alle Funktionen sind für alle frei, es gibt keine Pläne, Stufen oder Premium-Schalter.',
  },
  {
    id: 'billing-anbieter',
    punkt: 5,
    beschreibung: 'Billing-/Zahlungsanbieter-Code (billing/stripe/paywall)',
    regex: /billing|\bstripe\b|\bpaywall\b|\bpaddle\b|\bchargebee\b|\blemon[_-]?squeezy\b/i,
    nurCode: false,
    urlMuster: false,
    hinweis:
      'Es gibt nichts zu bezahlen: kein Billing, keine Zahlungsanbieter-Integration, keine Paywall (FREE_FOREVER.md).',
  },
  {
    id: 'seat-zaehlung',
    punkt: 6,
    beschreibung: 'Seat-Zählung oder Seat-Limit',
    regex: /seat[_-]?(?:limit|count)/i,
    nurCode: false,
    urlMuster: false,
    hinweis: 'Keine Seat-Zählung: beliebig viele Nutzer, auch in Unternehmen.',
  },
  {
    id: 'usage-limit',
    punkt: 7,
    beschreibung: 'Usage-Limit / Quota / Upgrade-Aufforderung',
    regex: /\b(?:usage[_-]?limit|quota[_-]?exceeded)\b|\bquota\b|rate[_-]?limit.*?upgrade/i,
    nurCode: false,
    urlMuster: false,
    hinweis: 'Keine Nutzungslimits und keine Upgrade-Aufforderungen.',
  },
  {
    id: 'trial-logik',
    punkt: 8,
    beschreibung: 'Trial-/Ablauf-Logik',
    regex:
      /\btrial\b|\btrial[_-]?(?:expired|period|days)\b|\bexpir(?:y|ation)\b.*?(?:licen[cs]e|trial)/i,
    nurCode: false,
    urlMuster: false,
    hinweis: 'Es gibt keine Testphase, die ablaufen könnte, das Produkt ist dauerhaft kostenlos.',
  },
  {
    id: 'phone-home',
    punkt: 9,
    beschreibung: 'HTTP(S)-URL in ausgeführtem Runtime-Code (Phone-Home/Update-Request)',
    regex: /https?:\/\/[^\s"'`<>)\]]+/i,
    nurCode: true,
    urlMuster: true,
    hinweis:
      'Runtime-Code darf keine externen URLs kontaktieren (kein Update-Check, kein Phone-Home). Links in Kommentaren sind erlaubt; echte Ausnahmen brauchen einen Allowlist-Eintrag mit Begründung.',
  },
];

// URLs, die reine Namensraum-/Schema-Bezeichner sind und nie per Netzwerk
// abgerufen werden (z. B. XML-Namespaces, JSON-Schema-$schema-Felder).
const TECHNISCHE_URL_AUSNAHMEN = [
  'http://www.w3.org/',
  'https://www.w3.org/',
  'http://json-schema.org/',
  'https://json-schema.org/',
  'https://json.schemastore.org/',
  'http://schemas.',
];

// ---------------------------------------------------------------------------
// Scan-Bereich
// ---------------------------------------------------------------------------

const SCAN_BEREICHE = [/^src\//, /^hooks\//, /^scripts\//, /^install\//, /^packages\/[^/]+\/src\//];

const AUSGESCHLOSSENE_ORDNER = new Set([
  'node_modules',
  'dist',
  'docs',
  'tests',
  '.github',
  '.git',
  'coverage',
  'build',
  'out',
]);

// Testdateien sind kein Runtime-Code (auch wenn sie co-located in src/ liegen)
// und enthalten gezielt Fixtures mit verbotenen Mustern.
const TESTDATEI_MUSTER = /\.(?:test|spec)\.[cm]?[jt]sx?$/i;

const CODE_ENDUNGEN = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.mts',
  '.cts',
  '.tsx',
  '.json',
  '.sh',
  '.bash',
  '.zsh',
  '.ps1',
  '.cmd',
  '.bat',
  '.command',
  '.yml',
  '.yaml',
]);

// Selbst-Ausnahmen: Der Guard und seine Allowlist enthalten die verbotenen
// Begriffe zwangsläufig als Musterdefinitionen bzw. Doku und sind daher
// fest vom Scan ausgenommen. Der zugehörige Test liegt unter tests/ und ist
// damit ohnehin außerhalb des Scan-Bereichs.
const SELBST_AUSNAHMEN = new Set([
  'scripts/assert-no-paid-gates.mjs',
  'scripts/paid-gates-allowlist.json',
]);

const JS_ENDUNGEN = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.mts',
  '.cts',
  '.tsx',
  '.json',
]);
// .cmd/.bat (REM-Kommentare) werden NICHT kommentarbereinigt —
// dort gilt jede Zeile als Code (streng; Ausweg ist die Allowlist).
const RAUTE_ENDUNGEN = new Set(['.sh', '.bash', '.zsh', '.ps1', '.command', '.yml', '.yaml']);

// ---------------------------------------------------------------------------
// Hilfsfunktionen
// ---------------------------------------------------------------------------

function hilfe() {
  process.stdout.write(
    [
      'AuditWall Free-Forever-Guard',
      '',
      'Aufruf: node scripts/assert-no-paid-gates.mjs [--root <pfad>] [--json]',
      '',
      '  --root <pfad>  Wurzelverzeichnis für den Scan (Default: Repo-Wurzel)',
      '  --json         Maschinenlesbare JSON-Ausgabe',
      '  --help, -h     Diese Hilfe',
      '',
      'Exit-Codes: 0 = sauber, 1 = Verstöße gefunden, 2 = Aufruf-/Konfigurationsfehler',
      '',
    ].join('\n'),
  );
}

function parseArgumente(argv) {
  const ergebnis = { root: null, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') {
      ergebnis.json = true;
    } else if (arg === '--root') {
      i += 1;
      if (i >= argv.length) {
        process.stderr.write('Fehler: --root benötigt einen Pfad als Argument.\n');
        process.exit(2);
      }
      ergebnis.root = argv[i];
    } else if (arg === '--help' || arg === '-h') {
      hilfe();
      process.exit(0);
    } else {
      process.stderr.write(`Fehler: Unbekanntes Argument »${arg}«. Siehe --help.\n`);
      process.exit(2);
    }
  }
  return ergebnis;
}

/** Findet den Beginn eines Zeilenkommentars `//`, ignoriert dabei `://` (URLs). */
function findeZeilenkommentar(text) {
  for (let i = 0; i + 1 < text.length; i += 1) {
    if (text[i] === '/' && text[i + 1] === '/' && (i === 0 || text[i - 1] !== ':')) {
      return i;
    }
  }
  return -1;
}

/**
 * Entfernt Kommentaranteile pro Zeile (heuristisch, ohne String-Parsing).
 * Liefert ein Array mit dem Code-Anteil jeder Zeile.
 */
function berechneCodeAnteile(zeilen, endung) {
  if (RAUTE_ENDUNGEN.has(endung)) {
    return zeilen.map((zeile) => {
      const i = zeile.indexOf('#');
      return i === -1 ? zeile : zeile.slice(0, i);
    });
  }
  if (!JS_ENDUNGEN.has(endung)) {
    return zeilen.slice();
  }
  let imBlockKommentar = false;
  return zeilen.map((zeile) => {
    let code = '';
    let rest = zeile;
    while (rest.length > 0) {
      if (imBlockKommentar) {
        const ende = rest.indexOf('*/');
        if (ende === -1) {
          rest = '';
          break;
        }
        imBlockKommentar = false;
        rest = rest.slice(ende + 2);
        continue;
      }
      const blockStart = rest.indexOf('/*');
      const zeilenStart = findeZeilenkommentar(rest);
      if (blockStart === -1 && zeilenStart === -1) {
        code += rest;
        rest = '';
      } else if (zeilenStart !== -1 && (blockStart === -1 || zeilenStart < blockStart)) {
        code += rest.slice(0, zeilenStart);
        rest = '';
      } else {
        code += rest.slice(0, blockStart);
        imBlockKommentar = true;
        rest = rest.slice(blockStart + 2);
      }
    }
    return code;
  });
}

/** Erster URL-Treffer in einer Zeile, der keine technische Namensraum-URL ist. */
function findeUrlTreffer(text, regex) {
  const global = new RegExp(
    regex.source,
    regex.flags.includes('g') ? regex.flags : `${regex.flags}g`,
  );
  let treffer;
  while ((treffer = global.exec(text)) !== null) {
    const url = treffer[0].toLowerCase();
    if (!TECHNISCHE_URL_AUSNAHMEN.some((praefix) => url.startsWith(praefix))) {
      return treffer;
    }
    if (treffer.index === global.lastIndex) {
      global.lastIndex += 1;
    }
  }
  return null;
}

function istImScanBereich(relPfad) {
  return SCAN_BEREICHE.some((bereich) => bereich.test(relPfad));
}

/** Sammelt alle Dateien unterhalb der Wurzel (relative Pfade mit `/`). */
function sammleDateien(wurzel) {
  const dateien = [];
  const stapel = [''];
  while (stapel.length > 0) {
    const rel = stapel.pop();
    const abs = rel === '' ? wurzel : path.join(wurzel, ...rel.split('/'));
    let eintraege;
    try {
      eintraege = readdirSync(abs, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const eintrag of eintraege) {
      const relKind = rel === '' ? eintrag.name : `${rel}/${eintrag.name}`;
      if (eintrag.isSymbolicLink()) {
        continue;
      }
      if (eintrag.isDirectory()) {
        if (!AUSGESCHLOSSENE_ORDNER.has(eintrag.name)) {
          stapel.push(relKind);
        }
      } else if (eintrag.isFile()) {
        dateien.push(relKind);
      }
    }
  }
  return dateien;
}

function istRelevanteDatei(relPfad) {
  if (SELBST_AUSNAHMEN.has(relPfad)) {
    return false;
  }
  const dateiname = path.basename(relPfad);
  if (TESTDATEI_MUSTER.test(dateiname)) {
    return false;
  }
  const endung = path.extname(relPfad).toLowerCase();
  if (endung === '.md' || endung === '.markdown') {
    return false;
  }
  if (!CODE_ENDUNGEN.has(endung)) {
    return false;
  }
  return istImScanBereich(relPfad);
}

/** Wandelt ein Pfadmuster mit `*`/`**` in eine RegExp um. */
function pfadMusterZuRegex(muster) {
  const maskiert = muster.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  const rx = maskiert.replace(/\*\*/g, '\0').replace(/\*/g, '[^/]*').replaceAll('\0', '.*');
  return new RegExp(`^${rx}$`);
}

function ladeAllowlist(wurzel) {
  const pfad = path.join(wurzel, 'scripts', 'paid-gates-allowlist.json');
  if (!existsSync(pfad)) {
    return [];
  }
  let roh;
  try {
    roh = JSON.parse(readFileSync(pfad, 'utf8'));
  } catch (fehler) {
    process.stderr.write(
      `Fehler: scripts/paid-gates-allowlist.json ist kein gültiges JSON: ${String(fehler)}\n`,
    );
    process.exit(2);
  }
  if (typeof roh !== 'object' || roh === null || !Array.isArray(roh.eintraege)) {
    process.stderr.write(
      'Fehler: scripts/paid-gates-allowlist.json muss ein Objekt mit dem Array »eintraege« sein.\n',
    );
    process.exit(2);
  }
  const gueltigeIds = new Set(MUSTER.map((m) => m.id));
  return roh.eintraege.map((eintrag, index) => {
    const wo = `scripts/paid-gates-allowlist.json, Eintrag ${index + 1}`;
    if (typeof eintrag !== 'object' || eintrag === null) {
      process.stderr.write(`Fehler: ${wo} ist kein Objekt.\n`);
      process.exit(2);
    }
    if (typeof eintrag.pfad !== 'string' || eintrag.pfad.length === 0) {
      process.stderr.write(`Fehler: ${wo}: Feld »pfad« (String) fehlt.\n`);
      process.exit(2);
    }
    if (typeof eintrag.musterId !== 'string' || eintrag.musterId.length === 0) {
      process.stderr.write(`Fehler: ${wo}: Feld »musterId« (String) fehlt.\n`);
      process.exit(2);
    }
    if (eintrag.musterId !== '*' && !gueltigeIds.has(eintrag.musterId)) {
      process.stderr.write(
        `Fehler: ${wo}: unbekannte musterId »${eintrag.musterId}«. Gültig: ${[...gueltigeIds].join(', ')} oder *.\n`,
      );
      process.exit(2);
    }
    if (typeof eintrag.begruendung !== 'string' || eintrag.begruendung.trim().length < 10) {
      process.stderr.write(
        `Fehler: ${wo}: Feld »begruendung« fehlt oder ist zu knapp. Jede Ausnahme muss nachvollziehbar begründet sein.\n`,
      );
      process.exit(2);
    }
    if (eintrag.enthaelt !== undefined && typeof eintrag.enthaelt !== 'string') {
      process.stderr.write(`Fehler: ${wo}: Feld »enthaelt« muss ein String sein.\n`);
      process.exit(2);
    }
    return {
      pfadRegex: pfadMusterZuRegex(eintrag.pfad),
      pfad: eintrag.pfad,
      musterId: eintrag.musterId,
      enthaelt: eintrag.enthaelt,
    };
  });
}

function istErlaubt(allowlist, fund) {
  return allowlist.some(
    (eintrag) =>
      eintrag.pfadRegex.test(fund.datei) &&
      (eintrag.musterId === '*' || eintrag.musterId === fund.musterId) &&
      (eintrag.enthaelt === undefined || fund.kontext.includes(eintrag.enthaelt)),
  );
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

function pruefeDatei(wurzel, relPfad) {
  const abs = path.join(wurzel, ...relPfad.split('/'));
  let inhalt;
  try {
    inhalt = readFileSync(abs, 'utf8');
  } catch (fehler) {
    process.stderr.write(`Warnung: ${relPfad} konnte nicht gelesen werden (${String(fehler)}).\n`);
    return null;
  }
  const zeilen = inhalt.split('\n');
  const endung = path.extname(relPfad).toLowerCase();
  const codeZeilen = berechneCodeAnteile(zeilen, endung);
  const funde = [];
  for (const muster of MUSTER) {
    const quelle = muster.nurCode ? codeZeilen : zeilen;
    for (let i = 0; i < quelle.length; i += 1) {
      const text = quelle[i];
      if (!text) {
        continue;
      }
      const treffer = muster.urlMuster
        ? findeUrlTreffer(text, muster.regex)
        : muster.regex.exec(text);
      if (treffer) {
        funde.push({
          datei: relPfad,
          zeile: i + 1,
          punkt: muster.punkt,
          musterId: muster.id,
          beschreibung: muster.beschreibung,
          kontext: zeilen[i].trim().slice(0, 200),
          hinweis: muster.hinweis,
        });
      }
    }
  }
  return funde;
}

function main() {
  const argumente = parseArgumente(process.argv.slice(2));
  const skriptOrdner = path.dirname(fileURLToPath(import.meta.url));
  const wurzel = path.resolve(argumente.root ?? path.join(skriptOrdner, '..'));
  if (!existsSync(wurzel)) {
    process.stderr.write(`Fehler: Wurzelverzeichnis »${wurzel}« existiert nicht.\n`);
    process.exit(2);
  }

  const allowlist = ladeAllowlist(wurzel);
  const dateien = sammleDateien(wurzel).filter(istRelevanteDatei).sort();

  let geprueft = 0;
  let unterdrueckt = 0;
  const verstoesse = [];
  for (const relPfad of dateien) {
    const funde = pruefeDatei(wurzel, relPfad);
    if (funde === null) {
      continue;
    }
    geprueft += 1;
    for (const fund of funde) {
      if (istErlaubt(allowlist, fund)) {
        unterdrueckt += 1;
      } else {
        verstoesse.push(fund);
      }
    }
  }

  verstoesse.sort((a, b) => (a.datei === b.datei ? a.zeile - b.zeile : a.datei < b.datei ? -1 : 1));
  const ok = verstoesse.length === 0;

  if (argumente.json) {
    process.stdout.write(
      `${JSON.stringify({ ok, wurzel, geprueft, unterdrueckt, treffer: verstoesse }, null, 2)}\n`,
    );
  } else if (ok) {
    process.stdout.write(
      `Free-Forever-Guard OK, keine Verstöße gefunden (${geprueft} Datei(en) geprüft, ${unterdrueckt} Treffer per Allowlist unterdrückt).\n`,
    );
  } else {
    const zeilenAusgabe = [
      `Free-Forever-Guard FEHLER, ${verstoesse.length} Verstoß/Verstöße gegen FREE_FOREVER.md gefunden`,
      `(${geprueft} Datei(en) geprüft, ${unterdrueckt} Treffer per Allowlist unterdrückt):`,
      '',
    ];
    for (const fund of verstoesse) {
      zeilenAusgabe.push(
        `  ${fund.datei}:${fund.zeile}: Muster »${fund.musterId}« (Guard-Punkt ${fund.punkt}: ${fund.beschreibung})`,
        `    > ${fund.kontext}`,
        `    Hinweis: ${fund.hinweis}`,
        '',
      );
    }
    zeilenAusgabe.push(
      'Falls es sich um einen begründeten Fehlalarm handelt (z. B. erklärender UI-Text),',
      'ergänze einen Eintrag mit Begründung in scripts/paid-gates-allowlist.json.',
      'Alles andere verstößt gegen FREE_FOREVER.md und darf nicht gemergt werden.',
      '',
    );
    process.stdout.write(zeilenAusgabe.join('\n'));
  }

  process.exitCode = ok ? 0 : 1;
}

main();
