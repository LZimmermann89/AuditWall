/**
 * Management-Report — ein menschenlesbarer Bericht einer Session
 * für Fachfremde (Management, Compliance, Betriebsrat).
 *
 * Aus den (bereits redigierten) Session-Events + Manifest wird ein
 * {@link ManagementReportModel} abgeleitet und in zwei Formen gerendert:
 *   - {@link renderManagementHtml}: SELF-CONTAINED HTML (inline CSS, KEINE
 *     externen Fonts/Skripte/Bilder, keine Remote-Quellen — CSP-tauglich,
 *     druckoptimiert),
 *   - {@link renderManagementPdf}: valides PDF über den eigenen zero-dep
 *     PDF-Writer (Helvetica-Standardfont, siehe `pdf-writer.ts`).
 *
 * Sprache Deutsch, verständlich für Fachfremde (ein kurzes Glossar erklärt die
 * Fachbegriffe). DETERMINISTISCH: KEIN Date.now() — der Berichtszeitpunkt kommt
 * aus den Event-/Manifest-Daten bzw. einem Parameter, sodass zwei Läufe
 * identische Ausgaben liefern.
 */

import {
  describeOutcome,
  summarizeActions,
  wasPrevented,
  type ActionRecord,
  type AuditEvent,
  type RiskLevel,
  type SessionManifest,
} from '@auditwall/audit-store';

import {
  buildPlainLanguageSteps,
  extractDateipfade,
  extractKommando,
  extractZielpfad,
  plural,
  risikoKlartext,
  riskanteAktionen,
  summarizeActivity,
  zaehleFreigaben,
  type ActivitySummary,
  type FreigabeZahlen,
} from './report-model.js';
import { renderPdf, type PdfBlock } from './pdf-writer.js';

/** Status der fälschungssichtbaren Aufzeichnung (Hash-Kette). */
export type ChainStatus = 'gültig' | 'ungültig' | 'nicht geprüft';

/** Ein Risiko-Eintrag im Bericht. */
export interface ManagementRisk {
  /** Uhrzeit (UTC, HH:MM:SS). */
  zeit: string;
  /** Risikostufe. */
  stufe: RiskLevel;
  /** Deutsche, fachfremd verständliche Beschreibung. */
  beschreibung: string;
  /** Belegter Ausgang, z. B. „von AuditWall gesperrt, nicht ausgeführt“. */
  ausgang: string;
  /** Kam die Aktion nachweislich nicht zur Ausführung? */
  verhindert: boolean;
  /** Auslösende Signale (redigiert, nie ein Rohwert). */
  signale: string[];
  /** Einfache-Sprache-Übersetzung der Signale (nie das rohe Kürzel allein). */
  klartext: string;
}

/** Datenmodell des Management-Reports. */
export interface ManagementReportModel {
  sessionId: string;
  agentName: string;
  agentModel: string;
  workspace: string;
  cwd: string;
  startedAt: string;
  endedAt: string | null;
  generatedAt: string;
  redactionModeLabel: string;
  toolVersion: string;
  machineName: string;
  chainStatus: ChainStatus;
  eventCount: number;
  activity: ActivitySummary;
  freigaben: FreigabeZahlen;
  executiveSummary: string[];
  /** „Leicht erklärt": nummerierte Schritt-für-Schritt-Erzählung in einfacher Sprache. */
  plainLanguageSteps: string[];
  risks: ManagementRisk[];
  openQuestions: string[];
  recommendations: string[];
  redactionCount: number;
  secretPatterns: string[];
}

/** Optionen für {@link buildManagementReportModel}. */
export interface ManagementReportOptions {
  /** Status der Hash-Kette (vom Aufrufer geprüft). Default: „nicht geprüft“. */
  chainStatus?: ChainStatus;
  /** Berichtszeitpunkt (ISO-UTC). Default: ended_at ?? created_at der Session. */
  generatedAt?: string;
  /** Anzahl Redaktionen (aus redactions.jsonl). Default: aus Events abgeleitet. */
  redactionCount?: number;
  /** Gefundene Secret-Muster. Default: aus Events abgeleitet. */
  secretPatterns?: string[];
  /** Zeilen aus policy-decisions.jsonl; nur ältere Akten brauchen sie für den Ausgang. */
  policyDecisions?: readonly unknown[];
}

const REDACTION_MODE_LABELS: Record<number, string> = {
  1: 'Modus 1 (Minimal: nur Metadaten)',
  2: 'Modus 2 (Standard: Inhalte redigiert)',
  3: 'Modus 3 (Vollbeleg: Rohdaten lokal verschlüsselt)',
};

const RISK_LABELS: Record<RiskLevel, string> = {
  none: 'kein',
  low: 'niedrig',
  medium: 'mittel',
  high: 'hoch',
  critical: 'kritisch',
};

/** Uhrzeit (UTC) aus einem ISO-Zeitstempel, z. B. „14:32:10“. */
function uhrzeit(iso: string): string {
  return iso.slice(11, 19);
}

/** Datum + Uhrzeit (UTC), z. B. „2026-07-05 14:32:10 UTC“. */
function datumUhrzeit(iso: string | null): string {
  return iso === null ? '-' : `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

/** Kürzt einen (redigierten) Text einzeilig auf höchstens `max` Zeichen. */
function kuerzen(text: string, max = 100): string {
  const einzeilig = text.replaceAll(/\s+/g, ' ').trim();
  return einzeilig.length > max ? `${einzeilig.slice(0, max - 1)}…` : einzeilig;
}

/** Fachfremd verständliche Beschreibung einer Aktion; der Ausgang steht gesondert. */
function beschreibeAktion(aktion: ActionRecord): string {
  const { event } = aktion;
  const [datei, ...weitere] = extractDateipfade(event);
  if (datei !== undefined) {
    const mehr = weitere.length > 0 ? ` und ${plural(weitere.length, 'weitere', 'weitere')}` : '';
    return `Datei ändern: ${kuerzen(datei, 80)}${mehr}`;
  }
  const kommando = extractKommando(event);
  if (kommando !== undefined) return `Kommando: ${kuerzen(kommando, 80)}`;
  if (event.tool !== undefined) {
    const ziel = extractZielpfad(event);
    const zusatz = ziel === undefined ? '' : ` (${kuerzen(ziel, 80)})`;
    return `Werkzeug: ${kuerzen(event.tool.name, 80)}${zusatz}`;
  }
  // Ohne Werkzeug bleibt die gespeicherte Erklärung, etwa bei abgeschalteten Hooks.
  const erklaerung = event.explanation.summary.trim().replace(/\.$/, '');
  return erklaerung === '' ? 'Aktion ohne nähere Angaben' : kuerzen(erklaerung, 200);
}

/** Leitet Secret-Muster aus `redaction.applied`-Events ab (Signal-Präfix). */
function secretMusterAusEvents(events: readonly AuditEvent[]): string[] {
  const muster = new Set<string>();
  for (const event of events) {
    if (event.event_type !== 'redaction.applied') continue;
    for (const signal of event.risk.signals) {
      if (signal.startsWith('secret-fund:')) {
        muster.add(signal.slice('secret-fund:'.length));
      }
    }
  }
  return [...muster].sort();
}

/** Zählt redigierte Fundstellen aus `redaction.applied`-Events (Fallback). */
function redaktionenAusEvents(events: readonly AuditEvent[]): number {
  let summe = 0;
  for (const event of events) {
    if (event.event_type === 'redaction.applied') {
      summe += event.risk.signals.filter((s) => s.startsWith('secret-fund:')).length;
    }
  }
  return summe;
}

/** Baut die Executive Summary (Absätze, einfache Sprache). */
function executiveSummary(
  manifest: SessionManifest,
  activity: ActivitySummary,
  eventCount: number,
  risikoAnzahl: number,
  redactionCount: number,
  chainStatus: ChainStatus,
): string[] {
  const absaetze: string[] = [];
  absaetze.push(
    `Ein KI-Programmierassistent (Agent „${manifest.session.agent.name}“, Modell ` +
      `„${manifest.session.agent.model}“) wurde in dieser Sitzung aufgezeichnet. ` +
      `Insgesamt ${eventCount === 1 ? 'wurde' : 'wurden'} ${plural(eventCount, 'Ereignis', 'Ereignisse')} protokolliert. ` +
      `Dabei wurden ${plural(activity.filesChanged, 'Datei-Änderung', 'Datei-Änderungen')} und ` +
      `${plural(activity.commandsRun, 'ausgeführtes Kommando', 'ausgeführte Kommandos')} beobachtet.`,
  );
  absaetze.push(
    risikoAnzahl === 0
      ? 'Es wurden keine Aktionen mit erhöhtem Risiko festgestellt.'
      : risikoAnzahl === 1
        ? 'Es wurde 1 Aktion mit erhöhtem Risiko festgestellt (siehe Risikoliste).'
        : `Es wurden ${risikoAnzahl} Aktionen mit erhöhtem Risiko festgestellt (siehe Risikoliste).`,
  );
  absaetze.push(
    redactionCount === 0
      ? 'Es wurden keine vertraulichen Angaben gefunden, die unkenntlich gemacht werden mussten.'
      : `In den aufgezeichneten Inhalten ${redactionCount === 1 ? 'wurde' : 'wurden'} ` +
          `${plural(redactionCount, 'vertrauliche Angabe', 'vertrauliche Angaben')} ` +
          '(z. B. Passwörter oder Zugangsschlüssel) automatisch unkenntlich gemacht (redigiert), ' +
          `bevor sie gespeichert ${redactionCount === 1 ? 'wurde' : 'wurden'}.`,
  );
  const integritaet =
    chainStatus === 'gültig'
      ? 'Die fälschungssichtbare Aufzeichnung ist unverändert (Hash-Kette geschlossen, Prüfung: gültig).'
      : chainStatus === 'ungültig'
        ? 'ACHTUNG: Die Prüfung der fälschungssichtbaren Aufzeichnung ist fehlgeschlagen. ' +
          'Die Aufzeichnung wurde möglicherweise nachträglich verändert oder ist beschädigt.'
        : 'Die fälschungssichtbare Aufzeichnung wurde für diesen Bericht nicht gesondert geprüft.';
  absaetze.push(integritaet);
  return absaetze;
}

/** Hohes Risiko, und nichts belegt, dass die Aktion unterblieb. */
function istSchwerUndMoeglich(r: ManagementRisk): boolean {
  return !r.verhindert && (r.stufe === 'high' || r.stufe === 'critical');
}

/** Baut die Liste offener Fragen (Heuristik). */
function offeneFragen(
  manifest: SessionManifest,
  risks: readonly ManagementRisk[],
  redactionCount: number,
  chainStatus: ChainStatus,
  fruehereAkte: string | undefined,
): string[] {
  const fragen: string[] = [];
  if (chainStatus === 'ungültig') {
    fragen.push(
      'Warum ist die Integritätsprüfung fehlgeschlagen? Wurde die Aufzeichnung nachträglich verändert?',
    );
  }
  if (fruehereAkte !== undefined) {
    fragen.push(
      `Diese Akte setzt eine frühere Akte derselben Sitzung fort (${fruehereAkte}). Dieser Bericht ` +
        'enthält nur den späteren Teil. Liegt die frühere Akte vor, und wurde sie geprüft?',
    );
  }
  if (manifest.session.ended_at === null) {
    fragen.push(
      'Die Sitzung ist nicht ordnungsgemäß beendet worden (kein Abschluss protokolliert). Ist die Aufzeichnung vollständig?',
    );
  }
  if (redactionCount > 0) {
    fragen.push(
      'Wurden die gefundenen Zugangsdaten/Geheimnisse nach diesem Vorfall gewechselt (rotiert)?',
    );
  }
  if (risks.some(istSchwerUndMoeglich)) {
    fragen.push(
      'Wurden die als hoch oder kritisch markierten Aktionen, die nicht gesperrt oder abgelehnt wurden, von einer Person geprüft?',
    );
  }
  if (fragen.length === 0) {
    fragen.push('Aus dieser Sitzung ergeben sich keine offenen Fragen.');
  }
  return fragen;
}

/** Baut die Empfehlungsliste (Heuristik). */
function empfehlungen(
  risks: readonly ManagementRisk[],
  redactionCount: number,
  chainStatus: ChainStatus,
): string[] {
  const liste: string[] = [];
  if (redactionCount > 0) {
    liste.push(
      'Die betroffenen Zugangsdaten/Geheimnisse vorsorglich wechseln (rotieren), auch wenn sie im Bericht unkenntlich gemacht wurden.',
    );
  }
  if (risks.some(istSchwerUndMoeglich)) {
    liste.push(
      'Die als hoch oder kritisch markierten Aktionen, die nicht gesperrt oder abgelehnt wurden, von einer fachkundigen Person nachprüfen lassen.',
    );
  }
  if (risks.some((r) => !r.verhindert)) {
    liste.push(
      'Für wiederkehrende riskante Aktionen strengere Regeln (Policies) aktivieren, damit sie künftig eine Freigabe erfordern.',
    );
  }
  if (chainStatus === 'ungültig') {
    liste.push(
      'Die Ursache der fehlgeschlagenen Integritätsprüfung klären, bevor der Bericht weiterverwendet wird.',
    );
  }
  liste.push(
    'Das signierte Beweispaket (Audit-Pack) archivieren und den Schlüssel-Fingerprint über einen zweiten Kanal bestätigen lassen.',
  );
  return liste;
}

/**
 * Baut das Berichtsmodell aus Events + Manifest. Fail-safe: fehlende Angaben
 * werden mit neutralen Werten gefüllt, es wird nie geworfen.
 */
export function buildManagementReportModel(
  events: readonly AuditEvent[],
  manifest: SessionManifest,
  options: ManagementReportOptions = {},
): ManagementReportModel {
  const chainStatus: ChainStatus = options.chainStatus ?? 'nicht geprüft';
  const activity = summarizeActivity(events);

  // Eine Zeile je Aktion. Dieselbe Grundlage nutzt die „Leicht erklärt“-Erzählung,
  // damit alle genannten Zahlen zusammenpassen.
  const aktionen = summarizeActions(events, { policyDecisions: options.policyDecisions ?? [] });
  const riskante = riskanteAktionen(aktionen);
  const risks: ManagementRisk[] = riskante.map((a) => ({
    zeit: uhrzeit((a.events[0] ?? a.event).time.observed_at),
    stufe: a.risk.level,
    beschreibung: beschreibeAktion(a),
    ausgang: describeOutcome(a),
    verhindert: wasPrevented(a),
    signale: a.risk.signals,
    klartext: a.risk.signals.length > 0 ? risikoKlartext(a.risk.signals) : '',
  }));

  const redactionCount = options.redactionCount ?? redaktionenAusEvents(events);
  const secretPatterns = options.secretPatterns ?? secretMusterAusEvents(events);
  const generatedAt =
    options.generatedAt ??
    manifest.session.ended_at ??
    manifest.created_at ??
    manifest.session.started_at;

  return {
    sessionId: manifest.session.session_id,
    agentName: manifest.session.agent.name,
    agentModel: manifest.session.agent.model,
    workspace: manifest.workspace,
    cwd: manifest.session.cwd,
    startedAt: manifest.session.started_at,
    endedAt: manifest.session.ended_at,
    generatedAt,
    redactionModeLabel:
      REDACTION_MODE_LABELS[manifest.redaction_mode] ?? String(manifest.redaction_mode),
    toolVersion: manifest.tool_version,
    machineName: manifest.machine_name,
    chainStatus,
    eventCount: events.length,
    activity,
    freigaben: zaehleFreigaben(aktionen),
    executiveSummary: executiveSummary(
      manifest,
      activity,
      events.length,
      risks.length,
      redactionCount,
      chainStatus,
    ),
    plainLanguageSteps: buildPlainLanguageSteps(events, activity, redactionCount, riskante),
    risks,
    openQuestions: offeneFragen(
      manifest,
      risks,
      redactionCount,
      chainStatus,
      events[0]?.start?.continues?.folder,
    ),
    recommendations: empfehlungen(risks, redactionCount, chainStatus),
    redactionCount,
    secretPatterns,
  };
}

/** Kurzes Glossar der Fachbegriffe (Reihenfolge: Begriff → Erklärung). */
const GLOSSAR: ReadonlyArray<[string, string]> = [
  [
    'Agent',
    'Ein KI-Programmierassistent, der auf Anweisung Code liest, schreibt oder Kommandos ausführt.',
  ],
  [
    'Redaktion',
    'Das automatische Unkenntlichmachen vertraulicher Angaben (z. B. Passwörter), bevor sie gespeichert werden.',
  ],
  [
    'Policy / Regel',
    'Eine Sicherheitsregel, die riskante Aktionen erkennt und je nach Einstellung blockiert oder zur Freigabe vorlegt.',
  ],
  [
    'Hash-Kette',
    'Eine fälschungssichtbare Verkettung aller Ereignisse: Wird nachträglich etwas verändert, fällt das bei der Prüfung auf.',
  ],
  ['Audit-Pack', 'Das weitergebbare, signierte Beweispaket der Sitzung.'],
];

const FOOTER_TEXT = 'Dieser Bericht wurde lokal erstellt. Es wurden keine Daten übertragen.';
const HONEST_NOTE =
  'Hinweis: Nachträgliche Änderungen an der Aufzeichnung werden erkennbar, aber nicht technisch ' +
  'unmöglich. Wer Daten und Schlüssel hat, kann eine Akte neu berechnen. Der Bericht zeigt ' +
  'beobachtbare Handlungen. Die internen „Gedanken“ des Modells zeigt er nicht.';

/** Escaped HTML-Sonderzeichen (verhindert HTML-/Attribut-Injection). */
export function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/** Rendert eine Metadaten-Tabellenzeile (HTML). */
function metaRow(label: string, wert: string): string {
  return `<tr><th scope="row">${escapeHtml(label)}</th><td>${escapeHtml(wert)}</td></tr>`;
}

/**
 * Rendert den Bericht als self-contained HTML (inline CSS, keine Remote-Quellen).
 */
export function renderManagementHtml(model: ManagementReportModel): string {
  const risikoZeilen =
    model.risks.length === 0
      ? '<tr><td colspan="4">Keine Aktionen mit erhöhtem Risiko.</td></tr>'
      : model.risks
          .map(
            (r) =>
              `<tr><td>${escapeHtml(r.zeit)}</td>` +
              `<td><span class="stufe stufe-${escapeHtml(r.stufe)}">${escapeHtml(RISK_LABELS[r.stufe])}</span></td>` +
              `<td>${escapeHtml(r.ausgang)}</td>` +
              `<td>${escapeHtml(r.beschreibung)}.${
                r.signale.length > 0
                  ? ` <span class="klartext">${escapeHtml(r.klartext)}</span>` +
                    ` <span class="signale">(${escapeHtml(r.signale.join(', '))})</span>`
                  : ''
              }</td></tr>`,
          )
          .join('\n');

  const liste = (eintraege: readonly string[]): string =>
    `<ul>${eintraege.map((e) => `<li>${escapeHtml(e)}</li>`).join('')}</ul>`;

  const glossar = GLOSSAR.map(
    ([begriff, erklaerung]) => `<dt>${escapeHtml(begriff)}</dt><dd>${escapeHtml(erklaerung)}</dd>`,
  ).join('');

  // KEINE externen Ressourcen: kein <link>, kein <script src>, kein url()
  // auf Remote-Hosts, keine Web-Fonts. Alles inline und lokal.
  return `<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Management-Report: Sitzung ${escapeHtml(model.sessionId)}</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { font-family: Helvetica, Arial, sans-serif; color: #1a1a1a; background: #ffffff;
    max-width: 860px; margin: 0 auto; padding: 32px 24px; line-height: 1.5; }
  h1 { font-size: 26px; margin: 0 0 4px; }
  h2 { font-size: 18px; margin: 28px 0 8px; border-bottom: 2px solid #e0e0e0; padding-bottom: 4px; }
  p { margin: 8px 0; }
  table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 14px; }
  th, td { border: 1px solid #d0d0d0; padding: 6px 8px; text-align: left; vertical-align: top; }
  thead th, table.meta th { background: #f2f2f2; }
  table.meta th { width: 220px; }
  ul, ol { margin: 8px 0; padding-left: 22px; }
  li { margin: 4px 0; }
  ol.leicht li { margin: 6px 0; }
  .lead { font-size: 15px; }
  .signale { color: #666; font-size: 12px; }
  .klartext { color: #1a1a1a; }
  .stufe { display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 12px; font-weight: bold; }
  .stufe-medium { background: #fff3cd; color: #7a5b00; }
  .stufe-high { background: #ffd9b3; color: #8a3b00; }
  .stufe-critical { background: #f8d7da; color: #7a1420; }
  .stufe-low, .stufe-none { background: #e2e3e5; color: #383d41; }
  dl { margin: 8px 0; }
  dt { font-weight: bold; margin-top: 6px; }
  dd { margin: 0 0 4px 0; color: #333; }
  footer { margin-top: 32px; padding-top: 12px; border-top: 2px solid #e0e0e0; font-size: 13px; color: #444; }
  .note { background: #f7f7f7; border-left: 4px solid #c0c0c0; padding: 8px 12px; margin: 12px 0; font-size: 13px; }
  @media print { body { max-width: none; padding: 0; } h2 { page-break-after: avoid; } tr { page-break-inside: avoid; } }
</style>
</head>
<body>
<h1>Management-Report</h1>
<p class="lead">Verständliche Zusammenfassung einer aufgezeichneten KI-Programmiersitzung.</p>

<table class="meta">
${metaRow('Sitzung (ID)', model.sessionId)}
${metaRow('Agent', model.agentName)}
${metaRow('Modell', model.agentModel)}
${metaRow('Arbeitsbereich', model.workspace)}
${metaRow('Arbeitsverzeichnis', model.cwd)}
${metaRow('Gestartet', datumUhrzeit(model.startedAt))}
${metaRow('Beendet', datumUhrzeit(model.endedAt))}
${metaRow('Berichtszeitpunkt', datumUhrzeit(model.generatedAt))}
${metaRow('Redaktionsmodus', model.redactionModeLabel)}
${metaRow('Integrität (Hash-Kette)', model.chainStatus)}
${metaRow('Tool-Version', model.toolVersion)}
${metaRow('Maschine (pseudonymisiert)', model.machineName)}
</table>

<h2>Executive Summary</h2>
${model.executiveSummary.map((p) => `<p>${escapeHtml(p)}</p>`).join('\n')}

<h2>Leicht erklärt</h2>
<p>Die folgende Aufzählung beschreibt in einfachen Worten Schritt für Schritt, was in dieser Sitzung geschehen ist.</p>
<ol class="leicht">
${model.plainLanguageSteps.map((s) => `<li>${escapeHtml(s)}</li>`).join('\n')}
</ol>

<h2>Was wurde gemacht?</h2>
<table>
<thead><tr><th>Kennzahl</th><th>Anzahl</th></tr></thead>
<tbody>
<tr><td>Protokollierte Ereignisse</td><td>${model.eventCount}</td></tr>
<tr><td>Nutzeranweisungen</td><td>${model.activity.prompts}</td></tr>
<tr><td>Ausgeführte Werkzeug-Aufrufe</td><td>${model.activity.toolCalls}</td></tr>
<tr><td>davon mit Fehler beendet</td><td>${model.activity.toolErrors}</td></tr>
<tr><td>Datei-Änderungen</td><td>${model.activity.filesChanged}</td></tr>
<tr><td>Ausgeführte Kommandos</td><td>${model.activity.commandsRun}</td></tr>
<tr><td>Bitten um Freigabe</td><td>${model.freigaben.angefragt}</td></tr>
<tr><td>davon danach ausgeführt</td><td>${model.freigaben.ausgefuehrt}</td></tr>
<tr><td>davon ohne aufgezeichnetes Ergebnis</td><td>${model.freigaben.ohneErgebnis}</td></tr>
<tr><td>Von AuditWall gesperrte Aktionen</td><td>${model.freigaben.gesperrt}</td></tr>
<tr><td>Abgelehnte Aktionen</td><td>${model.freigaben.abgelehnt}</td></tr>
<tr><td>Unkenntlich gemachte Angaben</td><td>${model.redactionCount}</td></tr>
</tbody>
</table>

<h2>Risiken</h2>
<table>
<thead><tr><th>Zeit (UTC)</th><th>Stufe</th><th>Ausgang</th><th>Aktion</th></tr></thead>
<tbody>
${risikoZeilen}
</tbody>
</table>

<h2>Offene Fragen</h2>
${liste(model.openQuestions)}

<h2>Empfehlungen</h2>
${liste(model.recommendations)}

<h2>Glossar</h2>
<dl>${glossar}</dl>

<footer>
<p class="note">${escapeHtml(HONEST_NOTE)}</p>
<p><strong>${escapeHtml(FOOTER_TEXT)}</strong></p>
</footer>
</body>
</html>
`;
}

/** Rendert den Bericht als PDF (über den eigenen zero-dep PDF-Writer). */
export function renderManagementPdf(model: ManagementReportModel): Buffer {
  const blocks: PdfBlock[] = [];
  blocks.push({ type: 'heading', text: 'Management-Report', level: 1 });
  blocks.push({
    type: 'paragraph',
    text: 'Verständliche Zusammenfassung einer aufgezeichneten KI-Programmiersitzung.',
  });

  blocks.push({
    type: 'table',
    headers: ['Feld', 'Wert'],
    rows: [
      ['Sitzung (ID)', model.sessionId],
      ['Agent', model.agentName],
      ['Modell', model.agentModel],
      ['Arbeitsbereich', model.workspace],
      ['Arbeitsverzeichnis', model.cwd],
      ['Gestartet', datumUhrzeit(model.startedAt)],
      ['Beendet', datumUhrzeit(model.endedAt)],
      ['Berichtszeitpunkt', datumUhrzeit(model.generatedAt)],
      ['Redaktionsmodus', model.redactionModeLabel],
      ['Integrität (Hash-Kette)', model.chainStatus],
      ['Tool-Version', model.toolVersion],
      ['Maschine (pseudonym.)', model.machineName],
    ],
  });

  blocks.push({ type: 'heading', text: 'Executive Summary', level: 2 });
  for (const absatz of model.executiveSummary) {
    blocks.push({ type: 'paragraph', text: absatz });
  }

  blocks.push({ type: 'heading', text: 'Leicht erklärt', level: 2 });
  blocks.push({
    type: 'paragraph',
    text: 'Die folgende Aufzählung beschreibt in einfachen Worten Schritt für Schritt, was in dieser Sitzung geschehen ist.',
  });
  model.plainLanguageSteps.forEach((schritt, i) => {
    blocks.push({ type: 'paragraph', text: `${i + 1}. ${schritt}` });
  });

  blocks.push({ type: 'heading', text: 'Was wurde gemacht?', level: 2 });
  blocks.push({
    type: 'table',
    headers: ['Kennzahl', 'Anzahl'],
    rows: [
      ['Protokollierte Ereignisse', String(model.eventCount)],
      ['Nutzeranweisungen', String(model.activity.prompts)],
      ['Ausgeführte Werkzeug-Aufrufe', String(model.activity.toolCalls)],
      ['davon mit Fehler beendet', String(model.activity.toolErrors)],
      ['Datei-Änderungen', String(model.activity.filesChanged)],
      ['Ausgeführte Kommandos', String(model.activity.commandsRun)],
      ['Bitten um Freigabe', String(model.freigaben.angefragt)],
      ['davon danach ausgeführt', String(model.freigaben.ausgefuehrt)],
      ['davon ohne aufgezeichnetes Ergebnis', String(model.freigaben.ohneErgebnis)],
      ['Von AuditWall gesperrte Aktionen', String(model.freigaben.gesperrt)],
      ['Abgelehnte Aktionen', String(model.freigaben.abgelehnt)],
      ['Unkenntlich gemachte Angaben', String(model.redactionCount)],
    ],
  });

  blocks.push({ type: 'heading', text: 'Risiken', level: 2 });
  if (model.risks.length === 0) {
    blocks.push({ type: 'paragraph', text: 'Keine Aktionen mit erhöhtem Risiko.' });
  } else {
    blocks.push({
      type: 'table',
      headers: ['Zeit (UTC)', 'Stufe', 'Ausgang', 'Aktion'],
      weights: [1, 1, 2, 4],
      rows: model.risks.map((r) => [
        r.zeit,
        RISK_LABELS[r.stufe],
        r.ausgang,
        r.signale.length > 0
          ? `${r.beschreibung}. ${r.klartext} (${r.signale.join(', ')})`
          : `${r.beschreibung}.`,
      ]),
    });
  }

  blocks.push({ type: 'heading', text: 'Offene Fragen', level: 2 });
  for (const frage of model.openQuestions) {
    blocks.push({ type: 'bullet', text: frage });
  }

  blocks.push({ type: 'heading', text: 'Empfehlungen', level: 2 });
  for (const empfehlung of model.recommendations) {
    blocks.push({ type: 'bullet', text: empfehlung });
  }

  blocks.push({ type: 'heading', text: 'Glossar', level: 2 });
  for (const [begriff, erklaerung] of GLOSSAR) {
    blocks.push({ type: 'bullet', text: `${begriff}: ${erklaerung}` });
  }

  blocks.push({ type: 'rule' });
  blocks.push({ type: 'paragraph', text: HONEST_NOTE });
  blocks.push({ type: 'paragraph', text: FOOTER_TEXT });

  return renderPdf(blocks, {
    title: `Management-Report: Sitzung ${model.sessionId}`,
    footer: FOOTER_TEXT,
  });
}

/** Bequemer Aufruf: Modell bauen + beide Formate rendern. */
export interface ManagementReportOutput {
  model: ManagementReportModel;
  html: string;
  pdf: Buffer;
}

/** Baut Modell und rendert HTML + PDF in einem Schritt. */
export function buildManagementReport(
  events: readonly AuditEvent[],
  manifest: SessionManifest,
  options: ManagementReportOptions = {},
): ManagementReportOutput {
  const model = buildManagementReportModel(events, manifest, options);
  return { model, html: renderManagementHtml(model), pdf: renderManagementPdf(model) };
}
