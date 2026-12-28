/**
 * Optionaler Team-Report (Feature A) — ein lokaler HTML-/PDF-Bericht über das
 * {@link TeamAggregate} mehrerer Audit-Packs (eine Firma / ein Team).
 *
 * Wiederverwendung der bestehenden Report-Infrastruktur:
 *   - {@link renderTeamHtml}: SELF-CONTAINED HTML (inline CSS, KEINE externen
 *     Fonts/Skripte/Bilder, keine Remote-Quellen — CSP-tauglich),
 *   - {@link renderTeamPdf}: valides PDF über den zero-dep {@link renderPdf}.
 *
 * DETERMINISTISCH: kein Date.now(), kein Zeitstempel im Dokument — zwei Läufe
 * über dasselbe Aggregat liefern byte-identische Ausgaben. Sprache Deutsch.
 *
 * GRENZEN werden im Bericht ausdrücklich genannt: aggregiert wird nur,
 * was ins Verzeichnis gepusht wurde (kein Realtime, kein Server); ungültige
 * Packs sind gelistet, aber nicht mitgezählt; Vertrauen in einen Signer ist nur
 * so stark wie der out-of-band abgeglichene Fingerprint.
 */

import { escapeHtml } from './management-report.js';
import { renderPdf, type PdfBlock } from './pdf-writer.js';
import type { TeamAggregate, TeamMetrics } from './team-aggregate.js';

const FOOTER_TEXT =
  'Dieser Team-Report wurde lokal erstellt (Dateisystem-Aggregation, kein Server, keine ' +
  'Datenübertragung).';

const HONEST_NOTE =
  'Grenzen: Ausgewertet wird nur, was in den gemeinsamen Ordner gepusht wurde. Der Report zeigt ' +
  'deshalb weder den aktuellen Stand noch zwingend alle Sessions. Ungültige oder nicht verankerte ' +
  'Packs sind unten gelistet, aber NICHT in die Zahlen eingerechnet. OFFENE (nicht versiegelte) ' +
  'Sessions werden gezählt und unten gesondert ausgewiesen, weil spätere Änderungen daran NICHT ' +
  'sicher auffallen. Von wem ein Pack stammt, zeigt erst der über einen zweiten Kanal abgeglichene ' +
  'Fingerprint.';

/** Kurzform eines Fingerprints für Tabellen (Anfang … Ende). */
function shortFingerprint(fp: string | undefined): string {
  if (fp === undefined) {
    return '-';
  }
  const ohnePraefix = fp.startsWith('sha256:') ? fp.slice('sha256:'.length) : fp;
  if (ohnePraefix.length <= 23) {
    return fp;
  }
  return `sha256:${ohnePraefix.slice(0, 11)}…${ohnePraefix.slice(-11)}`;
}

/** Zeitspanne „von – bis“ (nur Datum+Zeit, UTC) oder „—“. */
function zeitraum(earliest: string | null, latest: string | null): string {
  if (earliest === null && latest === null) {
    return '-';
  }
  const fmt = (iso: string | null): string =>
    iso === null ? '-' : `${iso.slice(0, 10)} ${iso.slice(11, 19)}`;
  return `${fmt(earliest)} bis ${fmt(latest)} UTC`;
}

/** Kompakte Maschinen-Kurzform (pseudonymisiert bleibt pseudonymisiert). */
function shortMachine(machine: string): string {
  const ohnePraefix = machine.startsWith('sha256:') ? machine.slice('sha256:'.length) : machine;
  return `sha256:${ohnePraefix.slice(0, 8)}`;
}

const METRIC_LABELS: ReadonlyArray<[keyof TeamMetrics, string]> = [
  ['sessions', 'Sessions'],
  ['events', 'Ereignisse'],
  ['filesChanged', 'Datei-Änderungen'],
  ['commandsRun', 'Kommandos'],
  ['riskyActions', 'Auffällige Aktionen'],
  ['blockedActions', 'Davon gesperrt oder abgelehnt'],
  ['approvalRequests', 'Bitten um Freigabe'],
  ['redactions', 'Redaktionen'],
];

/** Rendert das Aggregat als self-contained HTML (keine Remote-Quellen). */
export function renderTeamHtml(aggregate: TeamAggregate, options: { title?: string } = {}): string {
  const titel = options.title ?? 'Team-Report: AuditWall';

  const kennzahlZeilen = METRIC_LABELS.map(
    ([key, label]) => `<tr><td>${escapeHtml(label)}</td><td>${aggregate.totals[key]}</td></tr>`,
  ).join('\n');

  const rollupZeilen =
    aggregate.rollups.length === 0
      ? '<tr><td colspan="10">Keine gültigen Packs.</td></tr>'
      : aggregate.rollups
          .map(
            (r) =>
              `<tr><td>${escapeHtml(shortMachine(r.machineName))}</td>` +
              `<td>${escapeHtml(r.workspace)}</td>` +
              `<td>${r.metrics.sessions}</td>` +
              `<td>${r.metrics.events}</td>` +
              `<td>${r.metrics.filesChanged}</td>` +
              `<td>${r.metrics.commandsRun}</td>` +
              `<td>${r.metrics.riskyActions}</td>` +
              `<td>${r.metrics.blockedActions}</td>` +
              `<td>${r.metrics.approvalRequests}</td>` +
              `<td>${r.metrics.redactions}</td></tr>`,
          )
          .join('\n');

  const signerZeilen =
    aggregate.signers.length === 0
      ? '<tr><td colspan="4">Keine Signer (keine gültigen Packs).</td></tr>'
      : aggregate.signers
          .map(
            (s) =>
              `<tr><td class="mono">${escapeHtml(s.fingerprint)}</td>` +
              `<td>${
                s.trusted
                  ? `<span class="ok">vertraut</span>${s.name !== null ? `: ${escapeHtml(s.name)}` : ''}`
                  : '<span class="warn">unbekannt (Fingerprint nicht bestätigt)</span>'
              }</td>` +
              `<td>${s.packs}</td>` +
              `<td>${s.machines.length}</td></tr>`,
          )
          .join('\n');

  const ungueltigAbschnittHtml =
    aggregate.rejectedPacks.length === 0
      ? '<p>Keine ungültigen Packs. Alle geprüften Packs sind gültig.</p>'
      : `<table>
<thead><tr><th>Pack</th><th>Grund</th><th>Fingerprint</th></tr></thead>
<tbody>
${aggregate.rejectedPacks
  .map(
    (r) =>
      `<tr><td>${escapeHtml(r.label)}</td>` +
      `<td>${escapeHtml(r.reason)}</td>` +
      `<td class="mono">${escapeHtml(shortFingerprint(r.fingerprint))}</td></tr>`,
  )
  .join('\n')}
</tbody>
</table>`;

  const offenePacks = aggregate.validPacks.filter((p) => !p.finalized);
  const offeneAbschnittHtml =
    offenePacks.length === 0
      ? '<p>Keine offenen Sessions. Alle gezählten Packs stammen aus finalisierten (versiegelten) Sessions.</p>'
      : `<p class="note warn-note">${escapeHtml(
          `${offenePacks.length} von ${aggregate.packsValid} gezählten Packs stammen aus OFFENEN, ` +
            'nicht versiegelten Sessions. Spätere Änderungen daran fallen NICHT sicher auf, ihre ' +
            'Kennzahlen sind deshalb unsicher. Nur finalisierte Sessions ' +
            'tragen den signierten Längenanker und verankerte Datei-Hashes.',
        )}</p>
<table>
<thead><tr><th>Pack</th><th>Maschine</th><th>Projekt</th><th>Vorbehalt</th></tr></thead>
<tbody>
${offenePacks
  .map(
    (p) =>
      `<tr><td>${escapeHtml(p.label)}</td>` +
      `<td>${escapeHtml(shortMachine(p.machineName))}</td>` +
      `<td>${escapeHtml(p.workspace)}</td>` +
      `<td>${escapeHtml(p.warnings.join(' '))}</td></tr>`,
  )
  .join('\n')}
</tbody>
</table>`;

  return `<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(titel)}</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { font-family: Helvetica, Arial, sans-serif; color: #1a1a1a; background: #ffffff;
    max-width: 960px; margin: 0 auto; padding: 32px 24px; line-height: 1.5; }
  h1 { font-size: 26px; margin: 0 0 4px; }
  h2 { font-size: 18px; margin: 28px 0 8px; border-bottom: 2px solid #e0e0e0; padding-bottom: 4px; }
  p { margin: 8px 0; }
  table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 13px; }
  th, td { border: 1px solid #d0d0d0; padding: 6px 8px; text-align: left; vertical-align: top; }
  thead th, table.meta th { background: #f2f2f2; }
  table.meta th { width: 260px; }
  .mono { font-family: "Courier New", monospace; font-size: 11px; word-break: break-all; }
  .ok { color: #1a6f2b; font-weight: bold; }
  .warn { color: #8a3b00; font-weight: bold; }
  .lead { font-size: 15px; }
  footer { margin-top: 32px; padding-top: 12px; border-top: 2px solid #e0e0e0; font-size: 13px; color: #444; }
  .note { background: #f7f7f7; border-left: 4px solid #c0c0c0; padding: 8px 12px; margin: 12px 0; font-size: 13px; }
  .warn-note { background: #fff4e5; border-left-color: #b35900; color: #7a3b00; }
  @media print { body { max-width: none; padding: 0; } h2 { page-break-after: avoid; } tr { page-break-inside: avoid; } }
</style>
</head>
<body>
<h1>Team-Report</h1>
<p class="lead">Aggregierte Übersicht der lokal gesammelten KI-Audit-Packs eines Teams.</p>

<table class="meta">
<tr><th scope="row">Geprüfte Packs</th><td>${aggregate.packsTotal}</td></tr>
<tr><th scope="row">Gültig (gezählt)</th><td>${aggregate.packsValid}</td></tr>
<tr><th scope="row">Davon offen (nicht versiegelt)</th><td>${aggregate.packsOpen}</td></tr>
<tr><th scope="row">Ungültig (gelistet, nicht gezählt)</th><td>${aggregate.packsRejected}</td></tr>
<tr><th scope="row">Maschinen (pseudonymisiert)</th><td>${aggregate.machines.length}</td></tr>
<tr><th scope="row">Projekte</th><td>${aggregate.projects.length}</td></tr>
<tr><th scope="row">Zeitraum</th><td>${escapeHtml(zeitraum(aggregate.timespan.earliest, aggregate.timespan.latest))}</td></tr>
</table>

<h2>Summen (nur gültige Packs)</h2>
<table>
<thead><tr><th>Kennzahl</th><th>Anzahl</th></tr></thead>
<tbody>
${kennzahlZeilen}
</tbody>
</table>

<h2>Je Maschine und Projekt</h2>
<table>
<thead><tr><th>Maschine</th><th>Projekt</th><th>Sessions</th><th>Ereignisse</th><th>Dateien</th><th>Kommandos</th><th>Auffällig</th><th>Verhindert</th><th>Freigaben</th><th>Redakt.</th></tr></thead>
<tbody>
${rollupZeilen}
</tbody>
</table>

<h2>Signer (Vertrauensanker)</h2>
<p>Ein Signer gilt nur dann als „vertraut“, wenn sein Fingerprint über einen zweiten Kanal
bestätigt und in der Trust-Datei hinterlegt wurde.</p>
<table>
<thead><tr><th>Fingerprint</th><th>Vertrauen</th><th>Packs</th><th>Maschinen</th></tr></thead>
<tbody>
${signerZeilen}
</tbody>
</table>

<h2>Offene (nicht versiegelte) Sessions</h2>
${offeneAbschnittHtml}

<h2>Ungültige / nicht verankerte Packs</h2>
${ungueltigAbschnittHtml}

<footer>
<p class="note">${escapeHtml(HONEST_NOTE)}</p>
<p><strong>${escapeHtml(FOOTER_TEXT)}</strong></p>
</footer>
</body>
</html>
`;
}

/** Rendert das Aggregat als PDF (über den eigenen zero-dep PDF-Writer). */
export function renderTeamPdf(aggregate: TeamAggregate, options: { title?: string } = {}): Buffer {
  const titel = options.title ?? 'Team-Report: AuditWall';
  const blocks: PdfBlock[] = [];

  blocks.push({ type: 'heading', text: 'Team-Report', level: 1 });
  blocks.push({
    type: 'paragraph',
    text: 'Aggregierte Übersicht der lokal gesammelten KI-Audit-Packs eines Teams.',
  });

  blocks.push({
    type: 'table',
    headers: ['Feld', 'Wert'],
    rows: [
      ['Geprüfte Packs', String(aggregate.packsTotal)],
      ['Gültig (gezählt)', String(aggregate.packsValid)],
      ['Davon offen (nicht versiegelt)', String(aggregate.packsOpen)],
      ['Ungültig (gelistet, nicht gezählt)', String(aggregate.packsRejected)],
      ['Maschinen (pseudonymisiert)', String(aggregate.machines.length)],
      ['Projekte', String(aggregate.projects.length)],
      ['Zeitraum', zeitraum(aggregate.timespan.earliest, aggregate.timespan.latest)],
    ],
  });

  blocks.push({ type: 'heading', text: 'Summen (nur gültige Packs)', level: 2 });
  blocks.push({
    type: 'table',
    headers: ['Kennzahl', 'Anzahl'],
    rows: METRIC_LABELS.map(([key, label]) => [label, String(aggregate.totals[key])]),
  });

  blocks.push({ type: 'heading', text: 'Je Maschine und Projekt', level: 2 });
  if (aggregate.rollups.length === 0) {
    blocks.push({ type: 'paragraph', text: 'Keine gültigen Packs.' });
  } else {
    blocks.push({
      type: 'table',
      headers: [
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
      weights: [2, 2, 1, 1, 1, 1, 1, 1, 1, 1],
      rows: aggregate.rollups.map((r) => [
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
    });
  }

  blocks.push({ type: 'heading', text: 'Signer (Vertrauensanker)', level: 2 });
  blocks.push({
    type: 'paragraph',
    text:
      'Ein Signer gilt nur dann als „vertraut“, wenn sein Fingerprint über einen zweiten Kanal ' +
      'bestätigt und in der Trust-Datei hinterlegt wurde.',
  });
  if (aggregate.signers.length === 0) {
    blocks.push({ type: 'paragraph', text: 'Keine Signer (keine gültigen Packs).' });
  } else {
    blocks.push({
      type: 'table',
      headers: ['Fingerprint', 'Vertrauen', 'Packs', 'Masch.'],
      rows: aggregate.signers.map((s) => [
        shortFingerprint(s.fingerprint),
        s.trusted ? `vertraut${s.name !== null ? ` (${s.name})` : ''}` : 'unbekannt',
        String(s.packs),
        String(s.machines.length),
      ]),
    });
  }

  const offenePacksPdf = aggregate.validPacks.filter((p) => !p.finalized);
  blocks.push({ type: 'heading', text: 'Offene (nicht versiegelte) Sessions', level: 2 });
  if (offenePacksPdf.length === 0) {
    blocks.push({
      type: 'paragraph',
      text: 'Keine offenen Sessions. Alle gezählten Packs stammen aus finalisierten (versiegelten) Sessions.',
    });
  } else {
    blocks.push({
      type: 'paragraph',
      text:
        `${offenePacksPdf.length} von ${aggregate.packsValid} gezählten Packs stammen aus OFFENEN, ` +
        'nicht versiegelten Sessions. Spätere Änderungen daran fallen NICHT sicher auf, ihre ' +
        'Kennzahlen sind deshalb unsicher. Nur finalisierte Sessions ' +
        'tragen den signierten Längenanker und verankerte Datei-Hashes.',
    });
    blocks.push({
      type: 'table',
      headers: ['Pack', 'Maschine', 'Projekt', 'Vorbehalt'],
      rows: offenePacksPdf.map((p) => [
        p.label,
        shortMachine(p.machineName),
        p.workspace,
        p.warnings.join(' '),
      ]),
    });
  }

  blocks.push({ type: 'heading', text: 'Ungültige / nicht verankerte Packs', level: 2 });
  if (aggregate.rejectedPacks.length === 0) {
    blocks.push({
      type: 'paragraph',
      text: 'Keine ungültigen Packs. Alle geprüften Packs sind gültig.',
    });
  } else {
    blocks.push({
      type: 'table',
      headers: ['Pack', 'Grund', 'Fingerprint'],
      rows: aggregate.rejectedPacks.map((r) => [
        r.label,
        r.reason,
        shortFingerprint(r.fingerprint),
      ]),
    });
  }

  blocks.push({ type: 'rule' });
  blocks.push({ type: 'paragraph', text: HONEST_NOTE });
  blocks.push({ type: 'paragraph', text: FOOTER_TEXT });

  return renderPdf(blocks, { title: titel, footer: FOOTER_TEXT });
}
