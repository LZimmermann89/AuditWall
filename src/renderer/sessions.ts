/**
 * Reine Aggregations- und Beschriftungs-Helfer für die Session-Liste.
 *
 * ohne Preact-/DOM-Abhängigkeit, damit die Gruppierung mehrerer
 * gleichzeitiger Sessions (laufend vs. finalisiert) und die
 * Barrierefreiheits-Texte als reine Funktionen unter vitest testbar sind.
 */

import type { SessionListItem } from '../shared/types.js';

/** Eine nach Workspace gruppierte Session-Menge (für die Live-Session-Liste). */
export interface WorkspaceGruppe {
  workspace: string;
  /** Sessions dieses Workspaces, neueste zuerst. */
  sessions: SessionListItem[];
  /** Anzahl der gerade laufenden (nicht finalisierten) Sessions. */
  laufend: number;
  /** Startzeit der neuesten Session (für die Gruppen-Sortierung). */
  neuesteAktivitaet: string;
}

/** Eine Session läuft, solange sie nicht finalisiert ist (finalized_at == null). */
export function istLaufend(session: SessionListItem): boolean {
  return !session.finalized;
}

/** Zählt die gerade laufenden Sessions (mehrere gleichzeitig sind normal). */
export function zaehleLaufende(sessions: readonly SessionListItem[]): number {
  let n = 0;
  for (const s of sessions) {
    if (istLaufend(s)) {
      n += 1;
    }
  }
  return n;
}

/**
 * Vergleicht zwei Sessions „neueste zuerst": primär nach `startedAt` (ISO-UTC
 * sortiert lexikografisch korrekt), stabil per `ref` als Tie-Break — damit die
 * Reihenfolge deterministisch und ohne Wanduhr ist.
 */
function neuerZuerst(a: SessionListItem, b: SessionListItem): number {
  if (a.startedAt !== b.startedAt) {
    return a.startedAt < b.startedAt ? 1 : -1;
  }
  if (a.ref !== b.ref) {
    return a.ref < b.ref ? -1 : 1;
  }
  return 0;
}

/**
 * Gruppiert alle Sessions nach Workspace, sortiert innerhalb jeder Gruppe
 * neueste zuerst und die Gruppen nach ihrer jüngsten Aktivität (neueste Gruppe
 * oben). Gleich­aktive Gruppen werden stabil nach Workspace-Namen sortiert.
 * Mehrere laufende Sessions bleiben so nebeneinander sichtbar.
 */
export function gruppiereSessions(sessions: readonly SessionListItem[]): WorkspaceGruppe[] {
  const nachWorkspace = new Map<string, SessionListItem[]>();
  for (const s of sessions) {
    const liste = nachWorkspace.get(s.workspace);
    if (liste === undefined) {
      nachWorkspace.set(s.workspace, [s]);
    } else {
      liste.push(s);
    }
  }

  const gruppen: WorkspaceGruppe[] = [];
  for (const [workspace, liste] of nachWorkspace) {
    const sortiert = [...liste].sort(neuerZuerst);
    gruppen.push({
      workspace,
      sessions: sortiert,
      laufend: zaehleLaufende(sortiert),
      neuesteAktivitaet: sortiert[0]?.startedAt ?? '',
    });
  }

  gruppen.sort((a, b) => {
    if (a.neuesteAktivitaet !== b.neuesteAktivitaet) {
      return a.neuesteAktivitaet < b.neuesteAktivitaet ? 1 : -1;
    }
    return a.workspace < b.workspace ? -1 : a.workspace > b.workspace ? 1 : 0;
  });
  return gruppen;
}

/** Statuswort für eine Session (ehrlich: „läuft gerade" vs. „abgeschlossen"). */
export function liveStatusLabel(session: SessionListItem): string {
  return istLaufend(session) ? 'läuft gerade' : 'abgeschlossen';
}

/**
 * Ausformulierte Vorlese-Beschriftung einer Session-Karte (aria-label), damit
 * Screenreader-Nutzer Agent, Status, Ereigniszahl und Risiko in einem Satz
 * erfassen. Rein sprachlich — keine Pfade, keine Interna.
 */
export function sessionAriaLabel(session: SessionListItem): string {
  const status = liveStatusLabel(session);
  const events = session.eventCount === 1 ? '1 Ereignis' : `${session.eventCount} Ereignisse`;
  return (
    `Session ${session.sessionId}, Agent ${session.agentName}, ${status}, ` +
    `${events}, höchstes Risiko ${session.maxRiskLevel}.`
  );
}
