/**
 * Audit-Readiness-Report — aggregiert ALLE Sessions eines
 * Workspace zu einem kostenlosen Überblicks-Report (Türöffner).
 *
 * Beantwortet: Wie viele Sessions wurden auditiert? Welche Agenten? Welche
 * riskanten Aktionen? Welche Secrets wurden gefunden/redigiert? Welche Policies
 * fehlen? Welche MCP-Server sind riskant? Welche Repos haben keine KI-Regeln?
 * Welche Aktionen würden in einem strengeren Modus geblockt? Welche
 * Audit-Nachweise fehlen?
 *
 * Ausgabe als Markdown (+ optional HTML). Die PFLICHT-FUSSZEILE
 * ({@link READINESS_FOOTER}) steht wortgetreu in jedem
 * Report; eine optionale Kontaktzeile ist erlaubt — es werden NIE Daten
 * übertragen.
 *
 * Die Zähl-/Aggregationslogik ist fail-safe: leere oder kaputte Sessions
 * (fehlendes/ungültiges Manifest, kaputte JSONL-Zeilen) führen NIE zu einem
 * Absturz — sie werden robust übersprungen bzw. als „fehlender Nachweis“
 * ausgewiesen. Deterministisch (kein Date.now()), linear in der Datenmenge.
 */

import {
  canEnforcePolicy,
  describeOutcome,
  EVENTS_FILE,
  HASH_CHAIN_FILE,
  isObservation,
  isUnenforcedBlock,
  sessionManifestSchema,
  summarizeActions,
  verifyChainFiles,
  wasPrevented,
  type ActionRecord,
  type RiskLevel,
  type SessionManifest,
} from '@auditwall/audit-store';

import {
  extractMcpServer,
  istErhoehtesRisiko,
  parseEventsSafe,
  parseJsonlSafe,
  riskanteAktionen,
} from './report-model.js';
import { escapeHtml } from './management-report.js';

/**
 * Fußzeile jedes Readiness-Reports, in Markdown und HTML gleich.
 */
export const READINESS_FOOTER =
  'Dieser Report wurde lokal erstellt. Es wurden keine Daten übertragen.\n' +
  'Soll daraus ein formaler Auditbericht werden, gib das Exportpaket selbst an dein Audit-Team weiter.';

/** Rohdateien einer Session (so, wie die CLI sie von der Platte liest). */
export interface RawSessionFiles {
  /** Ordnername der Session (für Nachweis-Meldungen). */
  folderName: string;
  /** Inhalt von `manifest.json` (oder null, wenn nicht lesbar). */
  manifestJson: string | null;
  /** Inhalt von `events.jsonl` (oder null). */
  eventsJsonl: string | null;
  /** Inhalt von `hash-chain.jsonl` (oder null). */
  hashChainJsonl: string | null;
  /** Inhalt von `redactions.jsonl` (oder null). */
  redactionsJsonl: string | null;
  /** Inhalt von `policy-decisions.jsonl` (oder null). */
  policyDecisionsJsonl: string | null;
  /**
   * Ob das Repo KI-Regeln (CLAUDE.md/AGENTS.md/.cursorrules …) besitzt.
   * `null`/undefined = unbekannt (das Arbeitsverzeichnis war nicht prüfbar).
   */
  repoHasAiRules?: boolean | null;
}

/** Eingabe für {@link buildReadinessReport}. */
export interface ReadinessInput {
  /** Name des Workspace. */
  workspace: string;
  /** Alle gefundenen Sessions des Workspace. */
  sessions: readonly RawSessionFiles[];
  /** Berichtszeitpunkt (ISO-UTC). Default: jüngstes ended_at über alle Sessions. */
  generatedAt?: string;
  /** Optionale Kontaktzeile (KEINE Datenübertragung). */
  contactLine?: string;
}

/** Zählung riskanter Aktionen, gruppiert. */
export interface RiskyActionGroup {
  level: RiskLevel;
  label: string;
  count: number;
}

/** Aggregiertes Datenmodell des Readiness-Reports. */
export interface ReadinessData {
  workspace: string;
  generatedAt: string | null;
  totalSessions: number;
  validSessions: number;
  agents: string[];
  /** Auffällige Aktionen: ab Stufe „mittel“, gesperrt oder abgelehnt. */
  riskyActionCount: number;
  /** Davon nachweislich gesperrt oder abgelehnt. */
  preventedActionCount: number;
  /** Davon verlangte eine Regel die Sperre, ohne Wirkung auf den Agenten. */
  unenforcedBlockCount: number;
  riskyActions: RiskyActionGroup[];
  secretFindingCount: number;
  secretsByPattern: { pattern: string; count: number }[];
  mcpServers: { server: string; riskyCount: number; totalCount: number }[];
  reposWithoutAiRules: string[];
  reposUnknownAiRules: string[];
  stricterModeBlockable: number;
  missingEvidence: string[];
  missingPolicies: string[];
}

const RISK_LABELS: Record<RiskLevel, string> = {
  none: 'kein',
  low: 'niedrig',
  medium: 'mittel',
  high: 'hoch',
  critical: 'kritisch',
};

/** Parst ein Manifest robust (null bei Fehler). */
function parseManifest(json: string | null): SessionManifest | null {
  if (json === null || json === '') return null;
  try {
    const ergebnis = sessionManifestSchema.safeParse(JSON.parse(json));
    return ergebnis.success ? ergebnis.data : null;
  } catch {
    return null;
  }
}

/** Prüft die Hash-Kette einer Session robust (null, wenn nicht bestimmbar). */
function chainValid(session: RawSessionFiles): boolean | null {
  if (session.eventsJsonl === null && session.hashChainJsonl === null) {
    return null;
  }
  const map: Record<string, Buffer | null> = {
    [EVENTS_FILE]: session.eventsJsonl !== null ? Buffer.from(session.eventsJsonl, 'utf8') : null,
    [HASH_CHAIN_FILE]:
      session.hashChainJsonl !== null ? Buffer.from(session.hashChainJsonl, 'utf8') : null,
    'manifest.json':
      session.manifestJson !== null ? Buffer.from(session.manifestJson, 'utf8') : null,
  };
  try {
    return verifyChainFiles((name) => map[name] ?? null).valid;
  } catch {
    return null;
  }
}

/** Kurzlabel einer riskanten Aktion (redigierte Signale, nie Rohwerte). */
function riskyLabel(action: ActionRecord): string {
  const signal = action.risk.signals[0];
  if (signal !== undefined && signal !== '') return signal;
  return wasPrevented(action) ? describeOutcome(action) : action.event.event_type;
}

/**
 * Ließe sich die Aktion mit schärferen Regeln sperren? Das setzt voraus, dass der
 * Agent Sperren umsetzt, dass sie nicht ohnehin unterblieb und dass sie schwer wiegt
 * oder schon jetzt einer Regel aufgefallen ist.
 */
function waereSperrbar(action: ActionRecord): boolean {
  if (wasPrevented(action) || isObservation(action)) return false;
  if (!canEnforcePolicy(action.event.agent.name)) return false;
  const aktion = action.decision?.action;
  return (
    action.risk.level === 'high' ||
    action.risk.level === 'critical' ||
    aktion === 'ask' ||
    aktion === 'flag'
  );
}

/** Baut das aggregierte Datenmodell (fail-safe). */
export function aggregateReadiness(input: ReadinessInput): ReadinessData {
  const agents = new Set<string>();
  const riskyGroups = new Map<string, RiskyActionGroup>();
  let riskyActionCount = 0;
  let preventedActionCount = 0;
  let unenforcedBlockCount = 0;
  const secretCounts = new Map<string, number>();
  let secretFindingCount = 0;
  const mcp = new Map<string, { riskyCount: number; totalCount: number }>();
  const reposWithout = new Set<string>();
  const reposUnknown = new Set<string>();
  let stricterModeBlockable = 0;
  const missingEvidence: string[] = [];
  const missingPolicies: string[] = [];
  let validSessions = 0;
  let totalPolicyDecisions = 0;
  let neuestesEnde: string | null = null;

  for (const session of input.sessions) {
    const manifest = parseManifest(session.manifestJson);
    const events = parseEventsSafe(session.eventsJsonl);
    const redactions = parseJsonlSafe(session.redactionsJsonl);
    const decisions = parseJsonlSafe(session.policyDecisionsJsonl);
    totalPolicyDecisions += decisions.length;

    if (manifest !== null) {
      validSessions += 1;
      agents.add(`${manifest.session.agent.name} ${manifest.session.agent.version}`.trim());
      if (manifest.session.ended_at !== null) {
        if (neuestesEnde === null || manifest.session.ended_at > neuestesEnde) {
          neuestesEnde = manifest.session.ended_at;
        }
      }
      // Repos ohne KI-Regeln.
      const repo = manifest.session.cwd;
      if (session.repoHasAiRules === false) {
        reposWithout.add(repo);
      } else if (session.repoHasAiRules === null || session.repoHasAiRules === undefined) {
        reposUnknown.add(repo);
      }
    } else {
      missingEvidence.push(`Session „${session.folderName}“: Manifest fehlt oder ist ungültig.`);
    }

    // Gezählt wird je Aktion: Planung, Regelprüfung und Ergebnis sind zusammen eine.
    const aktionen = summarizeActions(events, { policyDecisions: decisions });
    const riskante = riskanteAktionen(aktionen);
    riskyActionCount += riskante.length;
    preventedActionCount += riskante.filter(wasPrevented).length;
    unenforcedBlockCount += riskante.filter(isUnenforcedBlock).length;
    stricterModeBlockable += aktionen.filter(waereSperrbar).length;
    for (const aktion of riskante) {
      const label = riskyLabel(aktion);
      const { level } = aktion.risk;
      const key = `${level}::${label}`;
      const vorhanden = riskyGroups.get(key);
      if (vorhanden !== undefined) {
        vorhanden.count += 1;
      } else {
        riskyGroups.set(key, { level, label, count: 1 });
      }
    }
    for (const aktion of aktionen) {
      const server = extractMcpServer(aktion.event);
      if (server !== undefined) {
        const eintrag = mcp.get(server) ?? { riskyCount: 0, totalCount: 0 };
        eintrag.totalCount += 1;
        if (istErhoehtesRisiko(aktion.risk.level)) eintrag.riskyCount += 1;
        mcp.set(server, eintrag);
      }
    }

    // Secret-Funde (aus redactions.jsonl, robust).
    for (const eintrag of redactions) {
      if (eintrag !== null && typeof eintrag === 'object' && !Array.isArray(eintrag)) {
        secretFindingCount += 1;
        const pattern = (eintrag as Record<string, unknown>)['pattern_id'];
        const key = typeof pattern === 'string' && pattern !== '' ? pattern : 'unbekannt';
        secretCounts.set(key, (secretCounts.get(key) ?? 0) + 1);
      }
    }

    // Fehlende Policy-Auswertung trotz riskanter Aktionen.
    if (riskante.length > 0 && decisions.length === 0) {
      missingPolicies.push(
        `Session „${session.folderName}“: auffällige Aktionen ohne aufgezeichnete Policy-Auswertung.`,
      );
    }

    // Fehlende Audit-Nachweise.
    const kette = chainValid(session);
    if (kette === false) {
      missingEvidence.push(
        `Session „${session.folderName}“: Hash-Kette UNGÜLTIG (manipuliert/beschädigt).`,
      );
    }
    if (manifest !== null && manifest.finalized_at === null) {
      missingEvidence.push(
        `Session „${session.folderName}“: nicht finalisiert (kein Siegel/keine Datei-Hashes).`,
      );
    }
    if (events.length === 0) {
      missingEvidence.push(`Session „${session.folderName}“: keine (lesbaren) Events.`);
    }
  }

  if (totalPolicyDecisions === 0 && input.sessions.length > 0) {
    missingPolicies.push(
      'Über alle Sessions wurden keine Policy-Entscheidungen aufgezeichnet. Ist eine Policy/Regelmenge aktiv?',
    );
  }

  const riskyActions = [...riskyGroups.values()].sort((a, b) => b.count - a.count);
  const secretsByPattern = [...secretCounts.entries()]
    .map(([pattern, count]) => ({ pattern, count }))
    .sort((a, b) => b.count - a.count);
  const mcpServers = [...mcp.entries()]
    .map(([server, v]) => ({ server, riskyCount: v.riskyCount, totalCount: v.totalCount }))
    .sort((a, b) => b.riskyCount - a.riskyCount || b.totalCount - a.totalCount);

  return {
    workspace: input.workspace,
    generatedAt: input.generatedAt ?? neuestesEnde,
    totalSessions: input.sessions.length,
    validSessions,
    agents: [...agents].sort(),
    riskyActionCount,
    preventedActionCount,
    unenforcedBlockCount,
    riskyActions,
    secretFindingCount,
    secretsByPattern,
    mcpServers,
    reposWithoutAiRules: [...reposWithout].sort(),
    reposUnknownAiRules: [...reposUnknown].sort(),
    stricterModeBlockable,
    missingEvidence,
    missingPolicies,
  };
}

/** Ergebnis von {@link buildReadinessReport}. */
export interface ReadinessReport {
  data: ReadinessData;
  markdown: string;
  html: string;
}

function datumUhrzeit(iso: string | null): string {
  return iso === null ? '-' : `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

/**
 * Neutralisiert einen angreiferbeeinflussten Freitext-Wert (pattern_id, Signal,
 * MCP-Servername …) für die Markdown-Ausgabe. Verhindert BEIDES:
 *
 *  1. den Ausbruch aus Tabellenzelle/Listenpunkt/Code-Span über Zeilenumbrüche
 *     (CR/LF und übrige C0-Steuerzeichen → Leerzeichen) und über `|`
 *     (Tabellen-Trenner, wird escaped);
 *  2. das Einschleusen NETZWERK-ziehender Konstrukte — Markdown-Bilder/Links
 *     `![](url)`/`[x](url)`, Autolinks `<url>` und rohes HTML `<img …>` — indem
 *     `\` `[` `]` `<` `>` und Backtick escaped/neutralisiert werden. So kann ein
 *     Report-Viewer keine Angreifer-URL abrufen (Zusage „keine Daten
 *     übertragen"). Kürzere Emphase (`*`/`_`) bleibt unangetastet
 *     — sie kann keine Ressource nachladen.
 *
 * Index-/zeichenbasiert, linear in der Länge (kein ReDoS, kein O(n²)).
 */
function mdZelle(wert: string): string {
  let out = '';
  for (const zeichen of wert) {
    const cp = zeichen.codePointAt(0) ?? 0;
    if (cp < 0x20 && cp !== 0x09) {
      out += ' '; // CR/LF und C0-Steuerzeichen (außer Tab) → Leerzeichen.
    } else if (zeichen === '<') {
      out += '&lt;'; // Autolink/rohes HTML unschädlich machen.
    } else if (zeichen === '>') {
      out += '&gt;';
    } else if (
      zeichen === '\\' ||
      zeichen === '|' ||
      zeichen === '`' ||
      zeichen === '[' ||
      zeichen === ']'
    ) {
      out += `\\${zeichen}`; // Markdown-aktive Zeichen literal machen.
    } else {
      out += zeichen;
    }
  }
  return out;
}

/** Rendert den Report als Markdown (inkl. Pflicht-Fußzeile). */
function renderMarkdown(data: ReadinessData, contactLine?: string): string {
  const z: string[] = [];
  z.push(`# Audit-Readiness-Report: Workspace „${mdZelle(data.workspace)}“`);
  z.push('');
  z.push(`_Berichtszeitpunkt: ${datumUhrzeit(data.generatedAt)}_`);
  z.push('');
  z.push('## Überblick');
  z.push('');
  z.push(
    `- Auditierte Sessions: **${data.totalSessions}** (davon mit gültigem Manifest: ${data.validSessions})`,
  );
  z.push(
    `- Genutzte Agenten: ${data.agents.length > 0 ? data.agents.map((a) => `\`${mdZelle(a)}\``).join(', ') : '-'}`,
  );
  z.push(
    `- Auffällige Aktionen: **${data.riskyActionCount}** (davon gesperrt oder abgelehnt: ${data.preventedActionCount})`,
  );
  if (data.unenforcedBlockCount > 0) {
    z.push(
      `- Sperrregel griff ohne Wirkung auf den Agenten: **${data.unenforcedBlockCount}** (bitte prüfen)`,
    );
  }
  z.push(`- Secret-Funde / Redaktionen: **${data.secretFindingCount}**`);
  z.push(`- Im strengeren Modus blockierbare Aktionen: **${data.stricterModeBlockable}**`);
  z.push('');

  z.push('## Auffällige Aktionen');
  z.push('');
  if (data.riskyActions.length === 0) {
    z.push('_Keine auffälligen Aktionen aufgezeichnet._');
  } else {
    z.push('| Stufe | Aktion/Signal | Anzahl |');
    z.push('| --- | --- | --- |');
    for (const r of data.riskyActions) {
      z.push(`| ${RISK_LABELS[r.level]} | ${mdZelle(r.label)} | ${r.count} |`);
    }
  }
  z.push('');

  z.push('## Secret-Funde / Redaktionen');
  z.push('');
  if (data.secretsByPattern.length === 0) {
    z.push('_Keine Secret-Funde._');
  } else {
    z.push('| Muster | Anzahl |');
    z.push('| --- | --- |');
    for (const s of data.secretsByPattern) {
      z.push(`| ${mdZelle(s.pattern)} | ${s.count} |`);
    }
  }
  z.push('');

  z.push('## Riskante MCP-Server');
  z.push('');
  if (data.mcpServers.length === 0) {
    z.push('_Keine MCP-Server-Nutzung aufgezeichnet._');
  } else {
    z.push('| MCP-Server | riskante Aufrufe | Aufrufe gesamt |');
    z.push('| --- | --- | --- |');
    for (const m of data.mcpServers) {
      z.push(`| ${mdZelle(m.server)} | ${m.riskyCount} | ${m.totalCount} |`);
    }
  }
  z.push('');

  z.push('## Repos ohne KI-Regeln');
  z.push('');
  if (data.reposWithoutAiRules.length === 0) {
    z.push('_Keine Repos ohne KI-Regeln festgestellt._');
  } else {
    for (const r of data.reposWithoutAiRules) z.push(`- \`${mdZelle(r)}\``);
  }
  if (data.reposUnknownAiRules.length > 0) {
    z.push('');
    z.push('_Nicht prüfbar (Arbeitsverzeichnis nicht zugänglich):_');
    for (const r of data.reposUnknownAiRules) z.push(`- \`${mdZelle(r)}\``);
  }
  z.push('');

  z.push('## Fehlende Policies');
  z.push('');
  if (data.missingPolicies.length === 0) {
    z.push('_Keine Lücken in der Policy-Abdeckung festgestellt._');
  } else {
    for (const p of data.missingPolicies) z.push(`- ${mdZelle(p)}`);
  }
  z.push('');

  z.push('## Fehlende Audit-Nachweise');
  z.push('');
  if (data.missingEvidence.length === 0) {
    z.push('_Keine fehlenden Nachweise: alle Sessions vollständig und unverändert._');
  } else {
    for (const m of data.missingEvidence) z.push(`- ${mdZelle(m)}`);
  }
  z.push('');

  z.push('---');
  z.push('');
  if (contactLine !== undefined && contactLine !== '') {
    z.push(contactLine);
    z.push('');
  }
  z.push(READINESS_FOOTER);
  z.push('');
  return z.join('\n');
}

/** Rendert den Report als self-contained HTML (keine Remote-Quellen). */
function renderHtml(data: ReadinessData, contactLine?: string): string {
  const tabelle = (kopf: string[], zeilen: string[][]): string =>
    `<table><thead><tr>${kopf.map((k) => `<th>${escapeHtml(k)}</th>`).join('')}</tr></thead>` +
    `<tbody>${zeilen
      .map((r) => `<tr>${r.map((c) => `<td>${escapeHtml(c)}</td>`).join('')}</tr>`)
      .join('')}</tbody></table>`;

  const liste = (eintraege: readonly string[], leer: string): string =>
    eintraege.length === 0
      ? `<p><em>${escapeHtml(leer)}</em></p>`
      : `<ul>${eintraege.map((e) => `<li>${escapeHtml(e)}</li>`).join('')}</ul>`;

  const footerHtml = escapeHtml(READINESS_FOOTER).replaceAll('\n', '<br>');
  const kontakt =
    contactLine !== undefined && contactLine !== '' ? `<p>${escapeHtml(contactLine)}</p>` : '';

  return `<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Audit-Readiness-Report: ${escapeHtml(data.workspace)}</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: Helvetica, Arial, sans-serif; color: #1a1a1a; background: #fff;
    max-width: 860px; margin: 0 auto; padding: 32px 24px; line-height: 1.5; }
  h1 { font-size: 24px; margin: 0 0 4px; }
  h2 { font-size: 18px; margin: 26px 0 8px; border-bottom: 2px solid #e0e0e0; padding-bottom: 4px; }
  table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 14px; }
  th, td { border: 1px solid #d0d0d0; padding: 6px 8px; text-align: left; }
  thead th { background: #f2f2f2; }
  ul { padding-left: 22px; }
  .kpi { display: flex; flex-wrap: wrap; gap: 12px; margin: 12px 0; }
  .kpi div { border: 1px solid #d0d0d0; border-radius: 8px; padding: 10px 14px; min-width: 140px; }
  .kpi b { display: block; font-size: 22px; }
  footer { margin-top: 28px; padding-top: 12px; border-top: 2px solid #e0e0e0; font-size: 13px; color: #444; }
  @media print { body { max-width: none; padding: 0; } }
</style>
</head>
<body>
<h1>Audit-Readiness-Report</h1>
<p>Workspace: <strong>${escapeHtml(data.workspace)}</strong> · Berichtszeitpunkt: ${escapeHtml(datumUhrzeit(data.generatedAt))}</p>

<div class="kpi">
  <div><b>${data.totalSessions}</b>auditierte Sessions</div>
  <div><b>${data.riskyActionCount}</b>auffällige Aktionen</div>
  <div><b>${data.preventedActionCount}</b>davon gesperrt oder abgelehnt</div>
${data.unenforcedBlockCount > 0 ? `  <div><b>${data.unenforcedBlockCount}</b>Sperrregel ohne Wirkung</div>\n` : ''}  <div><b>${data.secretFindingCount}</b>Secret-Funde</div>
  <div><b>${data.stricterModeBlockable}</b>im strengeren Modus blockierbar</div>
</div>

<h2>Genutzte Agenten</h2>
${liste(data.agents, 'Keine Agenten erkannt.')}

<h2>Auffällige Aktionen</h2>
${
  data.riskyActions.length === 0
    ? '<p><em>Keine auffälligen Aktionen aufgezeichnet.</em></p>'
    : tabelle(
        ['Stufe', 'Aktion/Signal', 'Anzahl'],
        data.riskyActions.map((r) => [RISK_LABELS[r.level], r.label, String(r.count)]),
      )
}

<h2>Secret-Funde / Redaktionen</h2>
${
  data.secretsByPattern.length === 0
    ? '<p><em>Keine Secret-Funde.</em></p>'
    : tabelle(
        ['Muster', 'Anzahl'],
        data.secretsByPattern.map((s) => [s.pattern, String(s.count)]),
      )
}

<h2>Riskante MCP-Server</h2>
${
  data.mcpServers.length === 0
    ? '<p><em>Keine MCP-Server-Nutzung aufgezeichnet.</em></p>'
    : tabelle(
        ['MCP-Server', 'riskante Aufrufe', 'Aufrufe gesamt'],
        data.mcpServers.map((m) => [m.server, String(m.riskyCount), String(m.totalCount)]),
      )
}

<h2>Repos ohne KI-Regeln</h2>
${liste(data.reposWithoutAiRules, 'Keine Repos ohne KI-Regeln festgestellt.')}
${data.reposUnknownAiRules.length > 0 ? `<p><em>Nicht prüfbar:</em></p>${liste(data.reposUnknownAiRules, '')}` : ''}

<h2>Fehlende Policies</h2>
${liste(data.missingPolicies, 'Keine Lücken in der Policy-Abdeckung festgestellt.')}

<h2>Fehlende Audit-Nachweise</h2>
${liste(data.missingEvidence, 'Keine fehlenden Nachweise: alle Sessions vollständig und unverändert.')}

<footer>
${kontakt}
<p>${footerHtml}</p>
</footer>
</body>
</html>
`;
}

/**
 * Baut den Readiness-Report (Datenmodell + Markdown + HTML). Fail-safe: leere
 * oder kaputte Sessions führen nie zu einem Absturz.
 */
export function buildReadinessReport(input: ReadinessInput): ReadinessReport {
  const data = aggregateReadiness(input);
  return {
    data,
    markdown: renderMarkdown(data, input.contactLine),
    html: renderHtml(data, input.contactLine),
  };
}
