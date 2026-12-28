/**
 * Sicherheits-Konstanten der Desktop-App — ohne
 * Electron-Import, damit die CSP und die Navigations-Erlaubnisregel unter
 * vitest testbar sind. Verdrahtet werden sie im Electron-Bootstrap (`main.ts`).
 *
 * Der Renderer lädt AUSSCHLIESSLICH lokale, gebündelte Assets über das eigene
 * `app://`-Protokoll; Remote-Quellen sind durch die CSP und die
 * Navigations-Härtung ausgeschlossen.
 */

import path from 'node:path';

/** Name des nur-lokalen App-Protokolls (registriert als standard + secure). */
export const APP_SCHEME = 'app';

/** Host des App-Protokolls; `app://bundle/…` liefert die gebündelten Assets. */
export const APP_HOST = 'bundle';

/** Ursprung des Renderers (`app://bundle`). */
export const APP_ORIGIN = `${APP_SCHEME}://${APP_HOST}`;

/** Einstiegsdokument des Renderers. */
export const APP_INDEX_URL = `${APP_ORIGIN}/index.html`;

/**
 * Strikte Content-Security-Policy:
 *   - `default-src 'self'` bindet alles an das lokale `app://`-Protokoll,
 *   - KEINE Remote-Quellen, KEIN `unsafe-eval`, KEIN `unsafe-inline`,
 *   - `connect-src 'none'` verbietet fetch/XHR/WebSocket vollständig,
 *   - Skripte/Styles nur als externe, gebündelte Dateien (kein Inline-Code).
 */
export const CSP_DIRECTIVES: readonly string[] = [
  "default-src 'self'",
  "base-uri 'none'",
  "object-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'none'",
  "frame-src 'none'",
  "child-src 'none'",
  "worker-src 'none'",
  "manifest-src 'self'",
  "form-action 'none'",
  "frame-ancestors 'none'",
];

/** Die CSP als ein zusammengesetzter Header-/Meta-Wert. */
export const CONTENT_SECURITY_POLICY = CSP_DIRECTIVES.join('; ');

/**
 * Erlaubt NUR Navigationen innerhalb des lokalen App-Ursprungs. Jede externe
 * URL (http/https/file/data/…) wird abgelehnt (fail-closed) — verdrahtet über
 * `will-navigate` und `setWindowOpenHandler`.
 */
export function istErlaubteNavigation(url: string): boolean {
  return url === APP_ORIGIN || url === `${APP_ORIGIN}/` || url.startsWith(`${APP_ORIGIN}/`);
}

/** MIME-Typen der gebündelten Assets (nur lokale, bekannte Endungen). */
export const BUNDLE_MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
};

/** Ergebnis der Auflösung einer `app://`-Anfrage (ohne Electron/FS). */
export type AppAnfragePlan =
  { art: 'datei'; ziel: string; contentType: string } | { art: 'fehler'; status: 400 | 403 | 404 };

/**
 * Löst eine `app://bundle/<pfad>`-Anfrage fail-closed in einen Ziel-Dateipfad
 * innerhalb von `bundleDir` auf — ohne Electron und ohne Dateizugriff, daher
 * unter vitest testbar. Fehlerfälle liefern einen HTTP-Status statt einer
 * Ausnahme:
 *   - unparsbare URL → 400,
 *   - fremder Host → 404,
 *   - fehlerhafte Prozentkodierung (URIError) → 400 (statt ungefangener Rejection),
 *   - `..`-/absoluter Ausbruch aus `bundleDir` → 403.
 */
export function planeAppAnfrage(rawUrl: string, bundleDir: string): AppAnfragePlan {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return { art: 'fehler', status: 400 };
  }
  if (url.host !== APP_HOST) {
    return { art: 'fehler', status: 404 };
  }
  let dekodiert: string;
  try {
    dekodiert = decodeURIComponent(url.pathname);
  } catch {
    // Fehlerhafte Prozentkodierung (z. B. app://bundle/%) → URIError abfangen.
    return { art: 'fehler', status: 400 };
  }
  const relativ = dekodiert.replace(/^\/+/, '');
  const zielName = relativ === '' ? 'index.html' : relativ;
  const ziel = path.resolve(bundleDir, zielName);

  // Containment: das aufgelöste Ziel MUSS innerhalb von bundleDir liegen.
  const rel = path.relative(bundleDir, ziel);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    return { art: 'fehler', status: 403 };
  }
  const contentType = BUNDLE_MIME[path.extname(ziel).toLowerCase()] ?? 'application/octet-stream';
  return { art: 'datei', ziel, contentType };
}
