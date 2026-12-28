/**
 * `auditwall export <session> [--out <pfad>] [--raw] [--confirm-raw]`
 *
 * Erzeugt das signierte Audit-Pack einer Session vollständig
 * lokal und offline. Standard = REDIGIERT: der verschlüsselte Rohdaten-Tresor
 * `evidence/snapshots/raw-vault/` wird HART ausgeschlossen. Der Rohdaten-Export
 * (`--raw`) verlangt die zusätzliche, ausdrückliche Bestätigung `--confirm-raw`
 * (nicht-interaktiv testbar) und warnt vor dem Offline-Brute-Force-Risiko gegen
 * die lokale Passphrase.
 *
 * Eine NOCH OFFENE Session erhält ein `export.created`-Event (in der Kette). Eine
 * bereits FINALISIERTE (versiegelte) Session wird NICHT verändert — das
 * Siegel bleibt unangetastet; der Export protokolliert dann kein Event in der
 * Kette (dokumentierte Grenze).
 */

import { closeSync, constants as fsConstants, mkdirSync, openSync, writeSync } from 'node:fs';
import path from 'node:path';

import {
  SCHEMA_VERSION,
  SessionStore,
  loadSession,
  loadSessionManifest,
  newEventId,
  resolveAuditRoot,
  verifyChain,
  type AuditEventInput,
} from '@auditwall/audit-store';
import {
  AUDIT_PACK_FILENAME,
  ECS_HASH_MANIFEST_FILENAME,
  ECS_JSONL_FILENAME,
  ECS_MAPPING_FILENAME,
  buildAuditPack,
  buildForensicExport,
  buildManagementReport,
  collectDeveloperExport,
} from '@auditwall/export-pack';

import type { ParsedArgs } from '../args.js';
import { CliError, type CliContext } from '../context.js';
import { resolveSessionRef } from '../session-lookup.js';

const O_NOFOLLOW: number = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0;

/** Schreibt Binärdaten symlink-sicher (O_NOFOLLOW), legt Elternordner an. */
function writeBinaerSicher(pfad: string, bytes: Buffer): void {
  mkdirSync(path.dirname(pfad), { recursive: true });
  const fd = openSync(
    pfad,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | O_NOFOLLOW,
    0o644,
  );
  try {
    writeSync(fd, bytes);
  } finally {
    closeSync(fd);
  }
}

/**
 * Erzeugt die optionalen Zusatz-Artefakte (Management-Report, Forensik/SIEM,
 * Entwicklerexport) neben dem Pack. Alles vollständig lokal/offline. Fehler
 * hier brechen den Pack-Export nicht ab — sie werden gemeldet.
 */
function emitZusatzberichte(
  ctx: CliContext,
  sessionDir: string,
  outDir: string,
  args: ParsedArgs,
): void {
  const wantReport = args.flags.has('report');
  const wantSiem = args.flags.has('siem');
  const wantDev = args.flags.has('dev-export');
  if (!wantReport && !wantSiem && !wantDev) {
    return;
  }

  if (wantReport || wantSiem) {
    const { events, manifest, policyDecisions } = loadSession(sessionDir);
    if (wantReport) {
      const chainStatus = verifyChain(sessionDir).valid ? 'gültig' : 'ungültig';
      const bericht = buildManagementReport(events, manifest, { chainStatus, policyDecisions });
      const htmlPfad = path.join(outDir, 'management-report.html');
      const pdfPfad = path.join(outDir, 'management-report.pdf');
      writeBinaerSicher(htmlPfad, Buffer.from(bericht.html, 'utf8'));
      writeBinaerSicher(pdfPfad, bericht.pdf);
      ctx.out(`Management-Report erstellt: ${htmlPfad}`);
      ctx.out(`Management-Report (PDF) erstellt: ${pdfPfad}`);
    }
    if (wantSiem) {
      const forensik = buildForensicExport(events, manifest);
      writeBinaerSicher(path.join(outDir, ECS_JSONL_FILENAME), Buffer.from(forensik.jsonl, 'utf8'));
      writeBinaerSicher(
        path.join(outDir, ECS_HASH_MANIFEST_FILENAME),
        Buffer.from(forensik.hashManifest, 'utf8'),
      );
      writeBinaerSicher(
        path.join(outDir, ECS_MAPPING_FILENAME),
        Buffer.from(forensik.mapping, 'utf8'),
      );
      ctx.out(
        `Forensik-/SIEM-Export erstellt: ${path.join(outDir, ECS_JSONL_FILENAME)} ` +
          `(+ Hash-Manifest, ${forensik.lineCount} Zeile(n))`,
      );
    }
  }

  if (wantDev) {
    const devDir = path.join(outDir, 'dev-export');
    const dev = collectDeveloperExport(sessionDir);
    for (const eintrag of dev.entries) {
      // Archiv-Pfade nutzen '/'-Trenner; für das Dateisystem umsetzen.
      const ziel = path.join(devDir, ...eintrag.path.split('/'));
      writeBinaerSicher(ziel, Buffer.from(eintrag.bytes));
    }
    ctx.out(`Entwicklerexport erstellt: ${devDir} (${dev.paths.length} Datei(en))`);
  }
}

/** Führt `auditwall export` aus. Liefert den Exit-Code. */
export function runExport(ctx: CliContext, args: ParsedArgs): number {
  const ref = args.positionals[0];
  if (ref === undefined) {
    throw new CliError(
      'Bitte eine Session angeben: auditwall export <sessionOrdnerOderId> [--out <pfad>] [--raw]. ' +
        'Vorhandene Sessions zeigt »auditwall sessions«.',
    );
  }
  const root = resolveAuditRoot(ctx.env);
  const sessionDir = resolveSessionRef(ref, root, ctx.cwd, ctx.err);

  const raw = args.flags.has('raw');
  const confirmRaw = args.flags.has('confirm-raw');
  if (raw && !confirmRaw) {
    throw new CliError(
      'Rohdaten-Export angefordert (--raw), aber nicht bestätigt. Der Rohdaten-Export nimmt den ' +
        'verschlüsselten Tresor evidence/snapshots/raw-vault/ mit ins Pack. Die verschlüsselten ' +
        'Rohdaten verlassen damit das Gerät und sind offline gegen die lokale Passphrase ' +
        'angreifbar (Brute-Force). Bestätige das ausdrücklich:\n' +
        '  auditwall export <session> --raw --confirm-raw',
    );
  }
  const includeRaw = raw && confirmRaw;

  // Offene Session: export.created in die Kette protokollieren (vor dem Bau,
  // damit das Pack sein eigenes Entstehen dokumentiert). Finalisierte Session:
  // Siegel NICHT anfassen.
  const manifest = loadSessionManifest(sessionDir);
  let eventProtokolliert = false;
  if (manifest.finalized_at === null) {
    const store = SessionStore.resumeSession(sessionDir);
    const event: AuditEventInput = {
      schema_version: SCHEMA_VERSION,
      event_id: newEventId(),
      event_type: 'export.created',
      agent: manifest.session.agent,
      session: { session_id: manifest.session.session_id, cwd: manifest.session.cwd },
      time: { observed_at: new Date().toISOString() },
      risk: { score: 0, level: 'none', signals: [] },
      explanation: {
        summary: includeRaw
          ? 'Audit-Pack exportiert (Rohdaten-Export, Tresor einbezogen).'
          : 'Audit-Pack exportiert (redigierter Standard-Export, Rohdaten-Tresor ausgeschlossen).',
        basis: ['event_type'],
      },
    };
    store.appendEvent(event);
    store.updateSessionMdSnapshot();
    eventProtokolliert = true;
  }

  const pack = buildAuditPack(sessionDir, { root, includeRaw });

  const outPfad =
    args.options['out'] !== undefined
      ? path.isAbsolute(args.options['out'])
        ? args.options['out']
        : path.resolve(ctx.cwd, args.options['out'])
      : path.join(sessionDir, 'export', AUDIT_PACK_FILENAME);
  writeBinaerSicher(outPfad, pack.zipBytes);
  emitZusatzberichte(ctx, sessionDir, path.dirname(outPfad), args);

  ctx.out(`Audit-Pack erstellt: ${outPfad}`);
  ctx.out(`Enthaltene Dateien: ${pack.entries.length}`);
  ctx.out(
    includeRaw
      ? 'Modus: ROHDATEN-EXPORT. Der verschlüsselte Rohdaten-Tresor ist enthalten.'
      : 'Modus: redigiert (Standard), ohne Rohdaten-Tresor.',
  );
  if (includeRaw) {
    ctx.out(
      'WARNUNG: Die verschlüsselten Rohdaten verlassen mit diesem Pack das Gerät. Wer das Pack ' +
        'erhält, kann die lokale Passphrase offline per Brute-Force angreifen. Nur an ' +
        'vertrauenswürdige Empfänger und über sichere Kanäle weitergeben.',
    );
  }
  if (eventProtokolliert) {
    ctx.out('Ein export.created-Event wurde an die (offene) Session angehängt.');
    ctx.out(
      'ACHTUNG: Diese Session ist NICHT finalisiert (versiegelt). Das Pack hat daher keinen ' +
        'signierten Längenanker und keine verankerten Datei-Hashes. Die letzten Events lassen sich ' +
        'unbemerkt entfernen, und Änderungen an Belegen unter evidence/ fallen NICHT auf. Für ein ' +
        'vollständig prüfbares Paket zuerst finalisieren (session.end) und dann exportieren.',
    );
  } else {
    ctx.out(
      'Hinweis: Die Session ist finalisiert (versiegelt). Der Export hängt deshalb kein ' +
        'Event an, das Siegel bleibt unverändert.',
    );
  }
  ctx.out('');
  ctx.out(`Schlüssel-Fingerprint: ${pack.fingerprint}`);
  ctx.out(
    'Teil dem Empfänger diesen Fingerprint über einen ZWEITEN Kanal mit. ' +
      'Prüfung des Packs beim Empfänger: auditwall verify --pack ' +
      `${path.basename(outPfad)}`,
  );
  ctx.out('Alles lokal erzeugt. Es wurden keine Daten übertragen.');
  return 0;
}
