/**
 * `auditwall sessions [--workspace <name>]`
 *
 * Listet alle lokalen Sessions unterhalb des Audit-Roots — Datum, Agent,
 * Session-ID, Eventzahl und Kurzstatus der Hash-Kette. Alles lokal, nur
 * Lesezugriffe.
 */

import { listSessions, resolveAuditRoot, verifyChain } from '@auditwall/audit-store';

import type { ParsedArgs } from '../args.js';
import type { CliContext } from '../context.js';

/** Feste Spaltenbreiten für eine gut lesbare Tabelle im Terminal. */
function pad(text: string, breite: number): string {
  return text.length >= breite ? text : text + ' '.repeat(breite - text.length);
}

/** Führt `auditwall sessions` aus. Liefert den Exit-Code. */
export function runSessions(ctx: CliContext, args: ParsedArgs): number {
  const root = resolveAuditRoot(ctx.env);
  const workspaceFilter = args.options['workspace'];
  const sessions = listSessions(root).filter(
    (session) => workspaceFilter === undefined || session.workspace === workspaceFilter,
  );

  if (sessions.length === 0) {
    ctx.out(
      workspaceFilter === undefined
        ? `Keine Sessions gefunden (Audit-Root: ${root}).`
        : `Keine Sessions im Workspace »${workspaceFilter}« gefunden (Audit-Root: ${root}).`,
    );
    return 0;
  }

  ctx.out(`Audit-Root: ${root}`);
  ctx.out('');
  ctx.out(
    `${pad('Datum', 12)}${pad('Workspace', 14)}${pad('Agent', 14)}${pad('Session-ID', 22)}${pad(
      'Events',
      8,
    )}${pad('Kette', 10)}Status`,
  );
  for (const session of sessions) {
    const kette = verifyChain(session.sessionDir);
    const agent = session.manifest?.session.agent.name ?? '?';
    const sessionId = session.manifest?.session.session_id ?? session.folderName;
    const status =
      session.manifest === null
        ? 'Manifest fehlt/ungültig'
        : session.manifest.finalized_at === null
          ? 'offen'
          : 'abgeschlossen';
    ctx.out(
      `${pad(session.date, 12)}${pad(session.workspace, 14)}${pad(agent, 14)}${pad(
        sessionId.slice(0, 20),
        22,
      )}${pad(String(kette.eventCount), 8)}${pad(kette.valid ? 'gültig' : 'ungültig', 10)}${status}`,
    );
  }
  ctx.out('');
  ctx.out(`${sessions.length} Session(s). Details: auditwall report <session-id>`);
  return 0;
}
