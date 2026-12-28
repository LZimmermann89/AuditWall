/**
 * `auditwall report <sessionDirOderId>`
 *
 * Erzeugt `session.md` aus `events.jsonl` + `manifest.json` neu und druckt eine
 * Kurzzusammenfassung: Events, Risiken, Redaktionen, Kettenstatus.
 *
 * Bei einer abgeschlossenen Session steht der Hash von `session.md` im Manifest. Weicht
 * der neu erzeugte Text davon ab (Akte einer anderen AuditWall-Version), bleibt die Datei
 * unverändert. Sonst würde `verify` danach eine Änderung melden.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

import {
  SESSION_FILES,
  generateSessionMd,
  loadSession,
  resolveAuditRoot,
  verifyChain,
  writeDateiSicher,
  type RiskLevel,
} from '@auditwall/audit-store';

import type { ParsedArgs } from '../args.js';
import { CliError, type CliContext } from '../context.js';
import { resolveSessionRef } from '../session-lookup.js';

const RISK_LABELS: Record<RiskLevel, string> = {
  none: 'kein',
  low: 'niedrig',
  medium: 'mittel',
  high: 'hoch',
  critical: 'kritisch',
};

/** Zählt nicht-leere Zeilen einer JSONL-Datei (z. B. redactions.jsonl). */
export function countJsonlLines(pfad: string): number {
  if (!existsSync(pfad)) {
    return 0;
  }
  return readFileSync(pfad, 'utf8')
    .split('\n')
    .filter((zeile) => zeile.trim() !== '').length;
}

/** Führt `auditwall report` aus. Liefert den Exit-Code. */
export function runReport(ctx: CliContext, args: ParsedArgs): number {
  const ref = args.positionals[0];
  if (ref === undefined) {
    throw new CliError(
      'Bitte eine Session angeben: auditwall report <sessionOrdnerOderId>. ' +
        'Vorhandene Sessions zeigt »auditwall sessions«.',
    );
  }
  const root = resolveAuditRoot(ctx.env);
  const sessionDir = resolveSessionRef(ref, root, ctx.cwd, ctx.err);

  const { events, manifest } = loadSession(sessionDir);
  const kette = verifyChain(sessionDir);
  const status = kette.valid ? 'gültig' : 'ungültig';

  const mdPfad = path.join(sessionDir, SESSION_FILES.sessionMd);
  const md = generateSessionMd(events, manifest, { hashChainStatus: status });
  const verankert = manifest.files[SESSION_FILES.sessionMd];
  const passt =
    verankert === undefined ||
    verankert === `sha256:${createHash('sha256').update(md, 'utf8').digest('hex')}`;
  if (passt) {
    writeDateiSicher(mdPfad, md);
  }

  const risikoZaehler = new Map<RiskLevel, number>();
  for (const event of events) {
    if (
      event.risk.level === 'medium' ||
      event.risk.level === 'high' ||
      event.risk.level === 'critical'
    ) {
      risikoZaehler.set(event.risk.level, (risikoZaehler.get(event.risk.level) ?? 0) + 1);
    }
  }
  const risiken =
    risikoZaehler.size === 0
      ? 'keine erhöhten Risiken'
      : (['critical', 'high', 'medium'] as const)
          .filter((stufe) => risikoZaehler.has(stufe))
          .map((stufe) => `${risikoZaehler.get(stufe)}× ${RISK_LABELS[stufe]}`)
          .join(', ');

  const redaktionen = countJsonlLines(path.join(sessionDir, SESSION_FILES.redactions));

  ctx.out(`Session: ${sessionDir}`);
  ctx.out(`Agent: ${manifest.session.agent.name} · Session-ID: ${manifest.session.session_id}`);
  ctx.out(`Events: ${events.length}`);
  ctx.out(`Risiken: ${risiken}`);
  ctx.out(`Redaktionen: ${redaktionen}`);
  ctx.out(`Hash-Kette: ${status} (${kette.eventCount} Event(s) geprüft)`);
  if (!kette.valid && kette.reason !== undefined) {
    const stelle =
      kette.brokenAtIndex !== undefined
        ? `, erste Bruchstelle: Index ${kette.brokenAtIndex}` +
          (kette.brokenEventId !== undefined ? ` (${kette.brokenEventId})` : '')
        : '';
    ctx.out(`  Grund: ${kette.reason}${stelle}`);
  }
  ctx.out(
    passt
      ? `session.md neu erzeugt: ${mdPfad}`
      : `session.md bleibt unverändert: ${mdPfad}\n` +
          '  Ihr Hash ist im Manifest verankert, und diese Version würde sie anders schreiben.',
  );
  return 0;
}
