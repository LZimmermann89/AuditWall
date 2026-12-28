/**
 * `auditwall readiness [workspace] [--out <pfad>] [--html]`
 *
 * Erzeugt den Audit-Readiness-Report über ALLE Sessions eines
 * Workspace (oder aller Workspaces, wenn keiner angegeben ist): Anzahl
 * auditierter Sessions, genutzte Agenten, riskante Aktionen, Secret-Funde,
 * fehlende Policies, riskante MCP-Server, Repos ohne KI-Regeln, im strengeren
 * Modus blockierbare Aktionen und fehlende Audit-Nachweise.
 *
 * Ausgabe: Markdown (Default) und optional HTML. Vollständig lokal/offline; die
 * Pflicht-Fußzeile steht wortgetreu im Report. Die
 * Aggregationslogik ist fail-safe gegen leere/kaputte Sessions.
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

import {
  SESSION_FILES,
  listSessions,
  resolveAuditRoot,
  writeDateiSicher,
} from '@auditwall/audit-store';
import { buildReadinessReport, type RawSessionFiles } from '@auditwall/export-pack';

import type { ParsedArgs } from '../args.js';
import type { CliContext } from '../context.js';

/** Bekannte Dateinamen, die „KI-Regeln“ eines Repos signalisieren. */
const KI_REGEL_DATEIEN: readonly string[] = [
  'CLAUDE.md',
  'AGENTS.md',
  '.cursorrules',
  path.join('.cursor', 'rules'),
  path.join('.github', 'copilot-instructions.md'),
  '.windsurfrules',
  '.clinerules',
];

/**
 * Prüft (rein lokal, read-only), ob ein Repo KI-Regeln besitzt.
 * `null`, wenn das Arbeitsverzeichnis nicht (mehr) existiert — dann ist die
 * Aussage „hat Regeln?“ schlicht nicht bestimmbar.
 */
function repoHasAiRules(cwd: string): boolean | null {
  if (cwd === '' || !existsSync(cwd)) {
    return null;
  }
  return KI_REGEL_DATEIEN.some((datei) => existsSync(path.join(cwd, datei)));
}

/** Liest eine Session-Datei als Text oder liefert null. */
function leseDatei(sessionDir: string, name: string): string | null {
  const pfad = path.join(sessionDir, name);
  try {
    return existsSync(pfad) ? readFileSync(pfad, 'utf8') : null;
  } catch {
    return null;
  }
}

/** Führt `auditwall readiness` aus. Liefert den Exit-Code. */
export function runReadiness(ctx: CliContext, args: ParsedArgs): number {
  const root = resolveAuditRoot(ctx.env);
  const workspaceFilter = args.positionals[0];

  const alle = listSessions(root);
  const gefiltert =
    workspaceFilter !== undefined ? alle.filter((s) => s.workspace === workspaceFilter) : alle;

  const sessions: RawSessionFiles[] = gefiltert.map((summary) => {
    const cwd = summary.manifest?.session.cwd ?? '';
    return {
      folderName: summary.folderName,
      manifestJson: leseDatei(summary.sessionDir, SESSION_FILES.manifest),
      eventsJsonl: leseDatei(summary.sessionDir, SESSION_FILES.events),
      hashChainJsonl: leseDatei(summary.sessionDir, SESSION_FILES.hashChain),
      redactionsJsonl: leseDatei(summary.sessionDir, SESSION_FILES.redactions),
      policyDecisionsJsonl: leseDatei(summary.sessionDir, SESSION_FILES.policyDecisions),
      repoHasAiRules: repoHasAiRules(cwd),
    };
  });

  const workspaceLabel = workspaceFilter ?? '(alle Workspaces)';
  const report = buildReadinessReport({ workspace: workspaceLabel, sessions });

  const mdPfad =
    args.options['out'] !== undefined
      ? path.isAbsolute(args.options['out'])
        ? args.options['out']
        : path.resolve(ctx.cwd, args.options['out'])
      : path.join(
          root,
          `readiness-report${workspaceFilter !== undefined ? `-${workspaceFilter}` : ''}.md`,
        );
  writeDateiSicher(mdPfad, report.markdown);
  ctx.out(`Audit-Readiness-Report (Markdown) erstellt: ${mdPfad}`);

  if (args.flags.has('html')) {
    const htmlPfad = mdPfad.replace(/\.md$/i, '') + '.html';
    writeDateiSicher(htmlPfad, report.html);
    ctx.out(`Audit-Readiness-Report (HTML) erstellt: ${htmlPfad}`);
  }

  const d = report.data;
  ctx.out('');
  ctx.out(`Workspace: ${d.workspace}`);
  ctx.out(`Auditierte Sessions: ${d.totalSessions} (mit gültigem Manifest: ${d.validSessions})`);
  ctx.out(`Genutzte Agenten: ${d.agents.length > 0 ? d.agents.join(', ') : '-'}`);
  ctx.out(
    `Auffällige Aktionen: ${d.riskyActionCount} (davon gesperrt oder abgelehnt: ${d.preventedActionCount})`,
  );
  if (d.unenforcedBlockCount > 0) {
    ctx.out(`Sperrregel ohne Wirkung auf den Agenten: ${d.unenforcedBlockCount}`);
  }
  ctx.out(`Secret-Funde / Redaktionen: ${d.secretFindingCount}`);
  ctx.out(`Im strengeren Modus blockierbar: ${d.stricterModeBlockable}`);
  ctx.out(`Fehlende Audit-Nachweise: ${d.missingEvidence.length}`);
  ctx.out('');
  ctx.out('Dieser Report wurde lokal erstellt. Es wurden keine Daten übertragen.');
  return 0;
}
