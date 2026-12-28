/**
 * `auditwall ingest [--workspace <name>] [--session <id>]`
 *
 * Liest EIN Event-JSON von stdin (Rohformat, siehe `raw-event.ts`) und
 * verarbeitet es vollständig lokal über die gemeinsame Ingest-Pipeline
 * ({@link ingestRawEvent}, siehe `../ingest-core.ts`):
 *
 *   1. validieren (Rohformat → normalisiertes Schema 0.1.0),
 *   2. Inhalte gemäß konfiguriertem Redaktionsmodus redigieren (Redactor),
 *   3. deterministische Erklärung erzeugen (Explainer),
 *   4. append-only an die Session anhängen (Audit Store: Hash-Kette),
 *   5. Funde in `redactions.jsonl` + `redaction.applied`-Event protokollieren,
 *   6. `session.md` aktualisieren; bei `session.end` die Session finalisieren.
 *
 * Dieselbe Kernlogik nutzt der Hook-Runner (`auditwall hook`) — die
 * Beweis-Pipeline wird also wiederverwendet statt dupliziert.
 */

import { ensureConfig, resolveAuditRoot } from '@auditwall/audit-store';

import type { ParsedArgs } from '../args.js';
import { CliError, type CliContext } from '../context.js';
import { PASSPHRASE_ENV, ingestRawEvent, sanitizeWorkspace } from '../ingest-core.js';
import { cliMeta } from '../meta.js';
import { parseRawIngestEvent } from '../raw-event.js';

export { PASSPHRASE_ENV } from '../ingest-core.js';

/** Führt `auditwall ingest` aus. Liefert den Exit-Code. */
export async function runIngest(ctx: CliContext, args: ParsedArgs): Promise<number> {
  const stdinText = (await ctx.readStdin()).trim();
  if (stdinText === '') {
    throw new CliError(
      'Kein Event auf stdin erhalten. Erwartet wird EIN JSON-Objekt, z. B.: ' +
        'echo \'{"event_type":"session.start"}\' | auditwall ingest',
    );
  }
  let rohJson: unknown;
  try {
    rohJson = JSON.parse(stdinText);
  } catch {
    throw new CliError('Die Eingabe auf stdin ist kein gültiges JSON.');
  }
  const raw = parseRawIngestEvent(rohJson);

  const root = resolveAuditRoot(ctx.env);
  const config = ensureConfig(root);
  const workspace = sanitizeWorkspace(args.options['workspace'] ?? config.workspace_default);
  const requestedSessionId = args.options['session'] ?? raw.session_id;

  const ergebnis = ingestRawEvent(raw, {
    root,
    workspace,
    workspaceVorgegeben: args.options['workspace'] !== undefined,
    requestedSessionId,
    configMode: config.redaction_mode,
    toolVersion: cliMeta().version,
    cwd: ctx.cwd,
    passphrase: ctx.env[PASSPHRASE_ENV],
    env: ctx.env,
  });

  if (ergebnis.openedNew) {
    ctx.out(`Neue Session angelegt: ${ergebnis.sessionDir}`);
  }
  ctx.out(
    `Event ${ergebnis.event.event_id} (${ergebnis.event.event_type}) aufgenommen: ` +
      `Session ${ergebnis.store.sessionId}, ${ergebnis.store.appendedEventCount} Event(s).`,
  );
  if (ergebnis.findings.length > 0) {
    ctx.out(
      `Redaktion: ${ergebnis.findings.length} Fund(e) redigiert und in redactions.jsonl protokolliert.`,
    );
  }
  if (ergebnis.rawVaultPathWritten !== null) {
    ctx.out(`Rohdaten verschlüsselt abgelegt (Modus 3): ${ergebnis.rawVaultPathWritten}`);
  }
  if (ergebnis.finalized) {
    ctx.out('Session finalisiert: Manifest mit Datei-Hashes geschrieben.');
  }
  return 0;
}
