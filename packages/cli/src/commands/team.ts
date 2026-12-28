/**
 * `auditwall team <ordner> [--out <report.html|pdf>] [--trust <trusted-signers.json>]`
 *
 * Liest alle `*.zip` in einem (geteilten) Ordner, prüft jedes Pack fail-closed
 * über {@link aggregateTeam} und gibt eine klare CLI-Tabelle aus — inklusive
 * einer Zeile für UNGÜLTIGE Packs (gelistet, aber NICHT mitgezählt).
 * Optional wird ein lokaler HTML-/PDF-Team-Report geschrieben.
 *
 * ETHOS: reine Datei-Aggregation, KEIN Server, KEIN Netz, kein offener Port. Es
 * wird nur ausgewertet, was aktiv in den Ordner gepusht wurde (siehe
 * `auditwall push`) — kein Realtime, keine erzwungene Vollständigkeit.
 *
 * GRENZE: Vertrauen in einen Signer ist nur so stark wie
 * der über einen zweiten Kanal (out-of-band) abgeglichene Fingerprint. Die
 * optionale Trust-Datei (`--trust`) hinterlegt genau diese Anker.
 */

import {
  closeSync,
  constants as fsConstants,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  statSync,
  writeSync,
} from 'node:fs';
import path from 'node:path';

import {
  aggregateTeam,
  parseTrustMap,
  renderTeamHtml,
  renderTeamPdf,
  type PackSource,
  type TeamAggregate,
  type TeamMetrics,
} from '@auditwall/export-pack';

import type { ParsedArgs } from '../args.js';
import { CliError, type CliContext } from '../context.js';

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

/** Kurzform eines pseudonymisierten Maschinennamens (bleibt pseudonymisiert). */
function shortMachine(machine: string): string {
  const hex = machine.startsWith('sha256:') ? machine.slice('sha256:'.length) : machine;
  return `sha256:${hex.slice(0, 8)}`;
}

/** Kurzform eines Fingerprints (Anfang … Ende) für die schmale CLI-Tabelle. */
function shortFingerprint(fp: string | undefined): string {
  if (fp === undefined) return '-';
  const hex = fp.startsWith('sha256:') ? fp.slice('sha256:'.length) : fp;
  if (hex.length <= 20) return fp;
  return `sha256:${hex.slice(0, 8)}…${hex.slice(-8)}`;
}

/** Rendert eine feste ASCII-Tabelle (Spalten linksbündig, Zahlen rechtsbündig). */
function tabelle(ctx: CliContext, headers: string[], rows: string[][], rechts: Set<number>): void {
  const breiten = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => (r[i] ?? '').length)),
  );
  const zeile = (zellen: string[]): string =>
    zellen
      .map((z, i) => {
        const b = breiten[i] ?? z.length;
        return rechts.has(i) ? z.padStart(b) : z.padEnd(b);
      })
      .join('  ');
  ctx.out(`  ${zeile(headers)}`);
  ctx.out(`  ${breiten.map((b) => '-'.repeat(b)).join('  ')}`);
  for (const r of rows) {
    ctx.out(`  ${zeile(headers.map((_, i) => r[i] ?? ''))}`);
  }
}

/** Zeitraum „von – bis“ (Datum + Zeit, UTC) oder „—“. */
function zeitraum(earliest: string | null, latest: string | null): string {
  const fmt = (iso: string | null): string =>
    iso === null ? '-' : `${iso.slice(0, 10)} ${iso.slice(11, 19)}`;
  if (earliest === null && latest === null) return '-';
  return `${fmt(earliest)} bis ${fmt(latest)} UTC`;
}

/** Liest die optionale Trust-Datei und baut die Trust-Map (Fingerprint → Name). */
function ladeTrust(ctx: CliContext, ref: string): Map<string, string> {
  const pfad = path.isAbsolute(ref) ? ref : path.resolve(ctx.cwd, ref);
  if (!statSync(pfad, { throwIfNoEntry: false })?.isFile()) {
    throw new CliError(`Trust-Datei (--trust) nicht gefunden: ${pfad}`);
  }
  let roh: unknown;
  try {
    roh = JSON.parse(readFileSync(pfad, 'utf8'));
  } catch (fehler) {
    throw new CliError(
      `Trust-Datei (--trust) ist kein gültiges JSON: ${fehler instanceof Error ? fehler.message : String(fehler)}`,
    );
  }
  try {
    return parseTrustMap(roh);
  } catch (fehler) {
    throw new CliError(fehler instanceof Error ? fehler.message : String(fehler));
  }
}

/** Liest alle regulären `*.zip`-Dateien eines Ordners als {@link PackSource}. */
function lesePacks(ordner: string): PackSource[] {
  const eintraege = readdirSync(ordner, { withFileTypes: true })
    .filter((e) => e.name.toLowerCase().endsWith('.zip'))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const packs: PackSource[] = [];
  for (const eintrag of eintraege) {
    const pfad = path.join(ordner, eintrag.name);
    // Symlinks überspringen (nie aus dem Ordner herausführen lassen).
    try {
      if (!lstatSync(pfad).isFile()) continue;
    } catch {
      continue;
    }
    packs.push({ label: eintrag.name, bytes: readFileSync(pfad) });
  }
  return packs;
}

/** Gibt das Aggregat als CLI-Tabellen aus. */
function druckeAggregat(ctx: CliContext, agg: TeamAggregate): void {
  ctx.out('AuditWall: Team-Übersicht');
  ctx.out('');
  ctx.out(
    `Packs: ${agg.packsTotal} geprüft · ${agg.packsValid} gültig (gezählt` +
      `${agg.packsOpen > 0 ? `, davon ${agg.packsOpen} OFFEN/nicht versiegelt` : ''}) · ` +
      `${agg.packsRejected} ungültig (gelistet, NICHT gezählt)`,
  );
  ctx.out(
    `Maschinen: ${agg.machines.length} · Projekte: ${agg.projects.length} · ` +
      `Zeitraum: ${zeitraum(agg.timespan.earliest, agg.timespan.latest)}`,
  );
  // Deutlicher Vorbehalt, wenn OFFENE (nicht versiegelte) Sessions mitgezählt
  // werden — sie sind NICHT tamper-evident (Manipulation sichtbar).
  if (agg.packsOpen > 0) {
    ctx.out('');
    ctx.out(
      `ACHTUNG: ${agg.packsOpen} von ${agg.packsValid} gezählten Packs sind OFFENE, nicht ` +
        'versiegelte Sessions. Spätere Änderungen daran fallen NICHT sicher auf, ihre Zahlen ' +
        'sind deshalb unsicher. Nur finalisierte (versiegelte) Sessions tragen ' +
        'den signierten Längenanker und verankerte Datei-Hashes. Details unten.',
    );
  }
  ctx.out('');

  // Je Maschine + Projekt.
  ctx.out('Je Maschine und Projekt:');
  if (agg.rollups.length === 0) {
    ctx.out('  (keine gültigen Packs)');
  } else {
    tabelle(
      ctx,
      [
        'Maschine',
        'Projekt',
        'Sess.',
        'Ereig.',
        'Dat.',
        'Kmd.',
        'Auff.',
        'Verh.',
        'Freig.',
        'Red.',
      ],
      agg.rollups.map((r) => [
        shortMachine(r.machineName),
        r.workspace,
        String(r.metrics.sessions),
        String(r.metrics.events),
        String(r.metrics.filesChanged),
        String(r.metrics.commandsRun),
        String(r.metrics.riskyActions),
        String(r.metrics.blockedActions),
        String(r.metrics.approvalRequests),
        String(r.metrics.redactions),
      ]),
      new Set([2, 3, 4, 5, 6, 7, 8, 9]),
    );
  }
  ctx.out('');

  // Summen.
  const t: TeamMetrics = agg.totals;
  ctx.out(
    `Summen (nur gültige Packs): ${t.sessions} Sessions · ${t.events} Ereignisse · ` +
      `${t.filesChanged} Datei-Änderungen · ${t.commandsRun} Kommandos · ` +
      `${t.riskyActions} auffällige Aktionen (davon ${t.blockedActions} gesperrt oder abgelehnt) · ` +
      `${t.approvalRequests} Bitten um Freigabe · ` +
      `${t.redactions} Redaktionen`,
  );
  if (agg.packsOpen > 0) {
    ctx.out(`  (davon aus ${agg.packsOpen} OFFENEN, nicht versiegelten Session(s))`);
  }
  ctx.out('');

  // Signer / Vertrauensanker.
  ctx.out('Signer (Fingerprints über einen zweiten Kanal abgleichen):');
  if (agg.signers.length === 0) {
    ctx.out('  (keine gültigen Packs)');
  } else {
    tabelle(
      ctx,
      ['Fingerprint', 'Vertrauen', 'Packs', 'Masch.'],
      agg.signers.map((s) => [
        shortFingerprint(s.fingerprint),
        s.trusted ? `vertraut${s.name !== null ? ` (${s.name})` : ''}` : 'unbekannt',
        String(s.packs),
        String(s.machines.length),
      ]),
      new Set([2, 3]),
    );
  }
  ctx.out('');

  // Ehrliche Liste der OFFENEN (nicht versiegelten) Sessions: gezählt, aber
  // NICHT tamper-evident. Die bereits berechneten per-Pack-warnings sichtbar
  // machen, statt sie stillschweigend zu verwerfen.
  const offene = agg.validPacks.filter((p) => !p.finalized);
  if (offene.length > 0) {
    ctx.out(
      `OFFENE (nicht versiegelte) Sessions (${offene.length}): GEZÄHLT, aber spätere ` +
        'Änderungen fallen NICHT sicher auf (kein signierter Längenanker, keine verankerten ' +
        'Datei-Hashes):',
    );
    for (const p of offene) {
      ctx.out(`  - ${p.label}  (${shortMachine(p.machineName)} · ${p.workspace})`);
      for (const w of p.warnings) {
        ctx.out(`      ${w}`);
      }
    }
    ctx.out('');
  }

  // Ehrliche Zeile für ungültige Packs.
  if (agg.rejectedPacks.length === 0) {
    ctx.out('Ungültige Packs: keine.');
  } else {
    ctx.out(
      `UNGÜLTIGE / nicht verankerte Packs (${agg.rejectedPacks.length}): GELISTET, NICHT ` +
        'mitgezählt:',
    );
    for (const r of agg.rejectedPacks) {
      ctx.out(`  - ${r.label}: ${r.reason}`);
      if (r.fingerprint !== undefined) {
        ctx.out(`      (Signatur-Fingerprint, falls ermittelbar: ${r.fingerprint})`);
      }
    }
  }
  ctx.out('');
  ctx.out(
    'Hinweis: Ausgewertet wird nur, was in den Ordner gepusht wurde. Von wem ein Pack ' +
      'stammt, zeigt erst der über einen zweiten Kanal bestätigte Fingerprint.',
  );
}

/** Führt `auditwall team` aus. Liefert den Exit-Code. */
export function runTeam(ctx: CliContext, args: ParsedArgs): number {
  const ordnerRef = args.positionals[0];
  if (ordnerRef === undefined || ordnerRef.trim() === '') {
    throw new CliError(
      'Bitte einen Ordner mit Audit-Packs angeben: auditwall team <ordner> ' +
        '[--out <report.html|pdf>] [--trust <trusted-signers.json>].',
    );
  }
  const ordner = path.isAbsolute(ordnerRef) ? ordnerRef : path.resolve(ctx.cwd, ordnerRef);
  const st = statSync(ordner, { throwIfNoEntry: false });
  if (st === undefined) {
    throw new CliError(`Ordner nicht gefunden: ${ordner}`);
  }
  if (!st.isDirectory()) {
    throw new CliError(`»${ordner}« ist kein Ordner.`);
  }

  const trust =
    args.options['trust'] !== undefined ? ladeTrust(ctx, args.options['trust']) : undefined;

  const packs = lesePacks(ordner);
  if (packs.length === 0) {
    ctx.out(`Keine *.zip-Dateien in ${ordner} gefunden, es gibt nichts auszuwerten.`);
    ctx.out('Packs landen dort über »auditwall push <ordner> --all«.');
    return 0;
  }

  const agg = aggregateTeam(packs, trust !== undefined ? { trust } : {});
  druckeAggregat(ctx, agg);

  // Optionaler lokaler Report (HTML oder PDF, per Endung erkannt).
  const outRef = args.options['out'];
  if (outRef !== undefined) {
    const outPfad = path.isAbsolute(outRef) ? outRef : path.resolve(ctx.cwd, outRef);
    const endung = path.extname(outPfad).toLowerCase();
    if (endung === '.html' || endung === '.htm') {
      writeBinaerSicher(outPfad, Buffer.from(renderTeamHtml(agg), 'utf8'));
      ctx.out('');
      ctx.out(`Team-Report (HTML) erstellt: ${outPfad}`);
    } else if (endung === '.pdf') {
      writeBinaerSicher(outPfad, renderTeamPdf(agg));
      ctx.out('');
      ctx.out(`Team-Report (PDF) erstellt: ${outPfad}`);
    } else {
      throw new CliError(
        `Unbekannte Report-Endung »${endung || '(keine)'}«. Bitte --out mit .html oder .pdf angeben.`,
      );
    }
  }

  return 0;
}
