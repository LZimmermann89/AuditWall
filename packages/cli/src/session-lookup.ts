/**
 * Auflösen von Session-Bezeichnern und Finden offener Sessions.
 *
 * Ein Session-Bezeichner kann sein:
 *   - ein Pfad zu einem Session-Ordner (absolut oder relativ),
 *   - eine Session-ID aus dem Manifest, ganz oder als eindeutiger Anfang,
 *   - der Ordnername einer Session (Timestamp-Agent-KurzID).
 *
 * „Offen“ ist eine Session, deren Manifest `finalized_at: null` trägt.
 */

import { existsSync, statSync } from 'node:fs';
import path from 'node:path';

import {
  SESSION_FILES,
  listSessions,
  listSessionsById,
  type SessionSummary,
} from '@auditwall/audit-store';

import { CliError } from './context.js';

/**
 * So viele Zeichen braucht ein Anfang mindestens. »auditwall sessions« kürzt lange
 * Kennungen, ein leerer oder vertippter Bezeichner soll trotzdem nichts treffen.
 */
const MINDESTLAENGE_ANFANG = 4;

function istSessionOrdner(pfad: string): boolean {
  try {
    return statSync(pfad).isDirectory() && existsSync(path.join(pfad, SESSION_FILES.manifest));
  } catch {
    return false;
  }
}

/**
 * Löst einen Session-Bezeichner (Pfad, Session-ID oder Ordnername) in einen
 * Session-Ordner auf. Wirft {@link CliError} (Exit 2), wenn nichts oder
 * Mehrdeutiges gefunden wird.
 *
 * Zu einer fortgesetzten Sitzung gibt es mehrere Akten. Die Session-ID meint dann
 * die jüngste; `melde` nennt die übrigen, damit keine übersehen wird.
 */
export function resolveSessionRef(
  ref: string,
  root: string,
  cwd: string,
  melde: (zeile: string) => void = () => undefined,
): string {
  const alsPfad = path.isAbsolute(ref) ? ref : path.resolve(cwd, ref);
  if (istSessionOrdner(alsPfad)) {
    return alsPfad;
  }

  const zurSitzung = listSessionsById(root, ref);
  const juengste = zurSitzung.at(-1);
  if (juengste !== undefined) {
    const uebrige = zurSitzung.slice(0, -1);
    if (uebrige.length > 0) {
      melde(
        `Hinweis: Zur Session »${ref}« gibt es ${zurSitzung.length} Akten. Verwendet wird die ` +
          'jüngste. Die übrigen lassen sich über ihren Pfad ansprechen:',
      );
      for (const akte of uebrige) melde(`  - ${akte.sessionDir}`);
    }
    return juengste.sessionDir;
  }

  const alle = listSessions(root);
  let treffer = alle.filter(
    (session) =>
      session.folderName === ref ||
      session.sessionDir === alsPfad ||
      // Von Hand umbenannte Ordner findet die Suche nach der Session-ID oben nicht.
      session.manifest?.session.session_id === ref,
  );

  if (treffer.length === 0 && ref.length >= MINDESTLAENGE_ANFANG) {
    treffer = alle.filter(({ manifest }) => manifest?.session.session_id.startsWith(ref));
    const kennungen = new Set(treffer.map(({ manifest }) => manifest?.session.session_id));
    const [kennung] = kennungen;
    if (kennungen.size === 1 && kennung !== undefined) {
      return resolveSessionRef(kennung, root, cwd, melde);
    }
  }

  if (treffer.length === 1) {
    return (treffer[0] as SessionSummary).sessionDir;
  }
  if (treffer.length > 1) {
    const liste = treffer.map((t) => `  - ${t.sessionDir}`).join('\n');
    throw new CliError(
      `Der Session-Bezeichner »${ref}« ist mehrdeutig. Bitte den vollständigen Pfad angeben:\n${liste}`,
    );
  }
  throw new CliError(
    `Keine Session zu »${ref}« gefunden (weder als Pfad noch als Session-ID unter ${root}). ` +
      'Vorhandene Sessions zeigt »auditwall sessions«.',
  );
}

/** Die jüngste offene Session mit dieser ID, gleich in welchem Workspace. */
export function findOpenSessionById(root: string, sessionId: string): SessionSummary | null {
  return (
    listSessionsById(root, sessionId)
      .filter(({ manifest }) => manifest?.finalized_at === null)
      .at(-1) ?? null
  );
}

/**
 * Findet die zuletzt geöffnete, noch offene Session eines Workspaces. Liefert
 * `null`, wenn keine offene Session existiert.
 */
export function findOpenSession(root: string, workspace: string): SessionSummary | null {
  const offene = listSessions(root).filter(
    (session) =>
      session.workspace === workspace &&
      session.manifest !== null &&
      session.manifest.finalized_at === null,
  );
  if (offene.length === 0) {
    return null;
  }
  // listSessions sortiert pro Ebene alphabetisch; der letzte Eintrag ist die
  // jüngste Session (Datums- und Timestamp-Ordner sortieren chronologisch).
  return offene[offene.length - 1] as SessionSummary;
}
