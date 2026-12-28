/**
 * Pfad-Containment für den Main-Prozess (fail-closed).
 *
 * Es darf AUSSCHLIESSLICH innerhalb des Audit-Wurzelordners gelesen werden.
 * Eine vom Renderer gelieferte Session-Referenz wird zuerst gegen die bekannten
 * Sessions aufgelöst (der Normalfall — der Renderer kennt nur von uns erzeugte
 * Referenzen). Nur ergänzend wird eine Referenz als Pfad interpretiert; dabei
 * werden `..`-Ausbrüche, absolute Ausbrüche und Symlink-Ausbrüche über
 * `realpathSync` erkannt und fail-closed abgelehnt.
 */

import { existsSync, realpathSync } from 'node:fs';
import path from 'node:path';

import { SESSION_FILES, listSessions } from '@auditwall/audit-store';

/** Fehler, wenn ein Pfad außerhalb des Audit-Wurzelordners läge. */
export class PathContainmentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PathContainmentError';
  }
}

/**
 * Stellt sicher, dass `kandidat` (nach Symlink-Auflösung) INNERHALB von `root`
 * liegt. Liefert den aufgelösten Realpfad zurück oder wirft
 * {@link PathContainmentError} (fail-closed).
 */
export function assertInsideRoot(kandidat: string, root: string): string {
  let realRoot: string;
  try {
    realRoot = realpathSync(root);
  } catch {
    throw new PathContainmentError('Audit-Wurzelordner ist nicht auflösbar.');
  }
  let realKandidat: string;
  try {
    realKandidat = realpathSync(kandidat);
  } catch {
    throw new PathContainmentError('Der angeforderte Pfad ist nicht auflösbar.');
  }
  const rel = path.relative(realRoot, realKandidat);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new PathContainmentError('Der angeforderte Pfad liegt außerhalb des Audit-Ordners.');
  }
  return realKandidat;
}

/** Prüft, ob ein Ordner ein Session-Ordner ist (enthält ein manifest.json). */
function istSessionOrdner(pfad: string): boolean {
  try {
    return existsSync(path.join(pfad, SESSION_FILES.manifest));
  } catch {
    return false;
  }
}

/**
 * Löst eine Session-Referenz (Session-ID, Ordnername oder — nur ergänzend —
 * Pfad) fail-closed in einen contained Session-Ordner auf.
 *
 * Reihenfolge:
 *   1. Bekannte Session per Session-ID oder Ordnername (immer innerhalb root).
 *   2. Ergänzend: als Pfad, relativ zu `root` aufgelöst und contained geprüft;
 *      absolute/`..`/Symlink-Ausbrüche werden abgelehnt.
 *
 * Wirft {@link PathContainmentError}, wenn nichts Contained gefunden wird.
 */
export function resolveContainedSessionDir(ref: string, root: string): string {
  const treffer = listSessions(root).filter(
    (session) => session.folderName === ref || session.manifest?.session.session_id === ref,
  );
  if (treffer.length === 1) {
    return assertInsideRoot((treffer[0] as { sessionDir: string }).sessionDir, root);
  }
  if (treffer.length > 1) {
    throw new PathContainmentError(`Die Session-Referenz »${ref}« ist mehrdeutig.`);
  }

  // Ergänzend: als Pfad interpretieren. Absolute Referenzen „gewinnen" bei
  // path.resolve — der Containment-Check unten fängt jeden Ausbruch fail-closed.
  const alsPfad = path.resolve(root, ref);
  const contained = assertInsideRoot(alsPfad, root);
  if (!istSessionOrdner(contained)) {
    throw new PathContainmentError(`Keine Session zu »${ref}« gefunden.`);
  }
  return contained;
}
