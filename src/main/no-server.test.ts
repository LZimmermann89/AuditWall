/**
 * Beleg (statisch), dass der Main-/Preload-Code KEINEN Server/Port erzeugt und
 * keine Netzwerk-APIs nutzt (kein Port, keine ausgehende
 * Verbindung). Jeder Treffer ist ein Testfehler.
 *
 * Zwei sich ergänzende Ebenen:
 *   1. Quell-Scan von src/main, src/preload, src/shared — schnell und direkt
 *      auf dem eigenen Runtime-Code.
 *   2. Abhängigkeits-Scan: Ausgehend von main.ts und preload.ts wird der reale
 *      Import-Graph verfolgt (relative Importe UND die Workspace-Pakete
 *      `@auditwall/...`). Genau diese Dateien bündelt esbuild in
 *      app-dist/main.mjs bzw. preload.cjs — sie laufen im echten Main-Prozess.
 *      Ein in einem eingebündelten Paketquelltext eingeführtes
 *      `node:net`/`createServer`/`listen` wird so ebenfalls erkannt, obwohl es
 *      außerhalb von src/ liegt. Der Scan ist reine Datei-Analyse (kein
 *      Electron, kein Build, kein Netz) und deshalb Teil von `npm run verify`.
 *
 * Nicht in den Graph importierte Pakete (z. B. das CLI-`selftest`, das
 * Netz-APIs für den Offline-Selbsttest nennt) werden NICHT gescannt, weil sie
 * auch nicht in den App-Main-Prozess gebündelt werden.
 *
 * Die Testdatei selbst enthält zwangsläufig die Suchmuster und ist daher von
 * der Prüfung ausgenommen.
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

const HIER = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.dirname(HIER); // …/src
const REPO = path.dirname(SRC); // Repo-Wurzel
const PKG_DIR = path.join(REPO, 'packages');
// Direkter Quell-Scan: Main (inkl. audit-service.ts, live-register.ts),
// Preload UND die geteilten shared-Module.
const SCAN_DIRS = [path.join(SRC, 'main'), path.join(SRC, 'preload'), path.join(SRC, 'shared')];

/** Verbotene Netzwerk-/Server-Muster im Runtime-Code. */
const VERBOTEN: ReadonlyArray<{ id: string; regex: RegExp }> = [
  { id: 'node-http', regex: /['"]node:(?:http|https|http2)['"]/ },
  { id: 'node-socket', regex: /['"]node:(?:net|tls|dgram)['"]/ },
  { id: 'node-dns', regex: /['"]node:dns(?:\/promises)?['"]/ },
  {
    id: 'bare-net-import',
    regex: /(?:require\(\s*|from\s+)['"](?:http|https|http2|net|tls|dgram|dns)['"]/,
  },
  {
    // Dynamischer Import eines Netzwerk-Moduls (umgeht die statischen from-Muster).
    id: 'dynamic-net-import',
    regex: /import\(\s*['"](?:node:)?(?:http|https|http2|net|tls|dgram|dns)['"]/,
  },
  { id: 'createServer', regex: /\bcreateServer\b/ },
  { id: 'listen', regex: /\.listen\s*\(/ },
  { id: 'websocket', regex: /\bnew\s+WebSocket\b/ },
  { id: 'eventsource', regex: /\bnew\s+EventSource\b/ },
  { id: 'send-beacon', regex: /\bsendBeacon\s*\(/ },
  { id: 'xml-http-request', regex: /\bXMLHttpRequest\b/ },
  { id: 'fetch', regex: /\bfetch\s*\(/ },
];

function sammleQuelldateien(dir: string): string[] {
  const out: string[] = [];
  for (const eintrag of readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, eintrag.name);
    if (eintrag.isDirectory()) {
      out.push(...sammleQuelldateien(p));
    } else if (
      eintrag.isFile() &&
      eintrag.name.endsWith('.ts') &&
      !eintrag.name.endsWith('.test.ts') &&
      eintrag.name !== 'testing.ts'
    ) {
      out.push(p);
    }
  }
  return out;
}

/** Sucht alle verbotenen Muster in `inhalt` und liefert deren IDs. */
function trefferIn(inhalt: string): string[] {
  return VERBOTEN.filter((m) => m.regex.test(inhalt)).map((m) => m.id);
}

/** Alle Import-/Require-Spezifizierer einer Datei (statisch UND dynamisch). */
function spezifizierer(inhalt: string): string[] {
  const out = new Set<string>();
  const muster = [
    /\bfrom\s+['"]([^'"]+)['"]/g, // import … from '…' / export … from '…'
    /\bimport\s+['"]([^'"]+)['"]/g, // Seiteneffekt-Import: import '…'
    /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g, // dynamischer Import
    /\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g, // require('…')
  ];
  for (const re of muster) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(inhalt)) !== null) {
      out.add(m[1] as string);
    }
  }
  return [...out];
}

/** Mögliche Quelldateien zu einem aufgelösten Basispfad (TS, .js→.ts, index). */
function kandidaten(base: string): string[] {
  const ohneJs = base.replace(/\.(js|jsx|mjs|cjs)$/, '');
  return [
    `${ohneJs}.ts`,
    `${ohneJs}.tsx`,
    `${base}.ts`,
    `${base}.tsx`,
    path.join(ohneJs, 'index.ts'),
    path.join(ohneJs, 'index.tsx'),
  ];
}

/**
 * Löst einen Spezifizierer auf die zugehörige Quelldatei auf — folgt relativen
 * Importen sowie `@auditwall/<paket>` (→ packages/<paket>/src). Externe Module
 * (electron, node:*, npm-Pakete) liefern null (werden nicht gebündelt).
 */
function aufloesen(vonDatei: string, spez: string): string | null {
  let base: string;
  if (spez.startsWith('.')) {
    base = path.resolve(path.dirname(vonDatei), spez);
  } else if (spez.startsWith('@auditwall/')) {
    const rest = spez.slice('@auditwall/'.length).split('/');
    const paket = rest[0] as string;
    const unterpfad = rest.slice(1);
    base = path.join(PKG_DIR, paket, 'src', ...(unterpfad.length > 0 ? unterpfad : ['index']));
  } else {
    return null;
  }
  for (const k of kandidaten(base)) {
    if (existsSync(k) && statSync(k).isFile()) {
      return k;
    }
  }
  return null;
}

/** Transitive Hülle aller aus `seeds` erreichbaren Quelldateien. */
function importHuelle(seeds: string[]): string[] {
  const gesehen = new Set<string>();
  const stapel = [...seeds];
  while (stapel.length > 0) {
    const datei = stapel.pop() as string;
    if (gesehen.has(datei)) {
      continue;
    }
    gesehen.add(datei);
    const inhalt = readFileSync(datei, 'utf8');
    for (const spez of spezifizierer(inhalt)) {
      const ziel = aufloesen(datei, spez);
      if (ziel !== null && !gesehen.has(ziel)) {
        stapel.push(ziel);
      }
    }
  }
  return [...gesehen];
}

describe('Kein Server, kein Port (statischer Selbst-Scan)', () => {
  it('findet keine Netzwerk-/Server-API im Main-/Preload-Quellcode', () => {
    const treffer: string[] = [];
    for (const dir of SCAN_DIRS) {
      for (const datei of sammleQuelldateien(dir)) {
        for (const id of trefferIn(readFileSync(datei, 'utf8'))) {
          treffer.push(`${path.basename(datei)}: ${id}`);
        }
      }
    }
    expect(treffer).toEqual([]);
  });

  it('prüft tatsächlich Dateien (Scan ist nicht leer)', () => {
    const alle = SCAN_DIRS.flatMap((dir) => sammleQuelldateien(dir));
    expect(alle.length).toBeGreaterThan(0);
  });

  it('findet keine Netzwerk-/Server-API in der gebündelten Import-Kette (inkl. @auditwall-Pakete)', () => {
    const seeds = [path.join(SRC, 'main', 'main.ts'), path.join(SRC, 'preload', 'preload.ts')];
    const dateien = importHuelle(seeds);

    // Beweis, dass die Kette WIRKLICH in die @auditwall-Pakete hineinreicht
    // (sonst wäre der Scan eine Attrappe, die nur src/ sähe).
    const inPakete = dateien.filter((d) => d.startsWith(PKG_DIR + path.sep));
    expect(inPakete.length).toBeGreaterThan(0);
    expect(dateien.some((d) => d.includes(path.join('packages', 'audit-store', 'src')))).toBe(true);

    const treffer: string[] = [];
    for (const datei of dateien) {
      for (const id of trefferIn(readFileSync(datei, 'utf8'))) {
        treffer.push(`${path.relative(REPO, datei)}: ${id}`);
      }
    }
    expect(treffer).toEqual([]);
  });
});
