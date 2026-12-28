/**
 * Minimales hash-basiertes Routing (kein Remote, keine History-API-Navigation
 * nach extern). Die reine `parseHash`-Funktion ist ohne DOM testbar.
 */

/** Bekannte View-Namen (Reihenfolge = Navigationsreihenfolge). */
export const ROUTES = [
  'sessions',
  'live',
  'projekte',
  'timeline',
  'event',
  'diff',
  'beleg',
  'selftest',
  'policy',
  'export',
  'readiness',
] as const;

export type RouteName = (typeof ROUTES)[number];

/** Aufgelöste Route: View-Name + Positionsparameter. */
export interface Route {
  name: RouteName;
  params: string[];
}

/** Prüft, ob ein String ein bekannter View-Name ist. */
export function istRouteName(wert: string): wert is RouteName {
  return (ROUTES as readonly string[]).includes(wert);
}

/**
 * Zerlegt einen `location.hash` (z. B. `#/timeline/<ref>`) in eine Route.
 * Unbekannte/leere Hashes fallen fail-safe auf die Session-Liste zurück.
 */
export function parseHash(hash: string): Route {
  const clean = hash.replace(/^#\/?/, '');
  const parts = clean
    .split('/')
    .filter((teil) => teil !== '')
    .map((teil) => {
      try {
        return decodeURIComponent(teil);
      } catch {
        return teil;
      }
    });
  const first = parts[0] ?? '';
  const name: RouteName = istRouteName(first) ? first : 'sessions';
  return { name, params: parts.slice(1) };
}

/** Baut einen Hash-Pfad aus Name und Parametern (für Navigations-Links). */
export function buildHash(name: RouteName, ...params: string[]): string {
  const encoded = params.map((p) => encodeURIComponent(p));
  return `#/${[name, ...encoded].join('/')}`;
}
