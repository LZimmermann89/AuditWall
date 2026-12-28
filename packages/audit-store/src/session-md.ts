/**
 * Generator für `session.md` — die menschenlesbare deutsche Timeline einer
 * Session.
 *
 * WICHTIG: `session.md` ist ein DERIVAT aus `events.jsonl` + `manifest.json`.
 * Die Datei ist NICHT Teil der Hash-Kette und kann jederzeit deterministisch
 * neu erzeugt werden. Beweiskraft haben ausschließlich `events.jsonl`,
 * `hash-chain.jsonl` und `manifest.json`.
 *
 * Die Fußzeile „Hash-Kette: gültig/ungültig" wird vom Aufrufer gesetzt
 * (z. B. `SessionStore.finalizeSession` nach `verifyChain`), weil dieser
 * Generator selbst keine Integritätsprüfung durchführt.
 */

import { isApprovalRequest } from './action-outcomes.js';
import { adapterCoverage } from './adapter-coverage.js';
import type { AuditEvent, RiskLevel } from './schema.js';
import type { SessionManifest } from './store.js';

/** Status der Hash-Kette für die Fußzeile — wird vom Aufrufer bestimmt. */
export type HashChainStatus = 'gültig' | 'ungültig' | 'nicht geprüft';

/** Optionen für `generateSessionMd`. */
export interface SessionMdOptions {
  /** Ergebnis der Kettenprüfung des Aufrufers (Default: „nicht geprüft"). */
  hashChainStatus?: HashChainStatus;
}

const REDACTION_MODE_LABELS: Record<number, string> = {
  1: '1 (Minimal: nur Metadaten)',
  2: '2 (Standard: Inhalte redigiert)',
  3: '3 (Vollbeleg: Rohdaten lokal verschlüsselt)',
};

const RISK_LABELS: Record<RiskLevel, string> = {
  none: 'kein',
  low: 'niedrig',
  medium: 'mittel',
  high: 'hoch',
  critical: 'kritisch',
};

/** Uhrzeit (UTC) aus einem ISO-Zeitstempel, z. B. "14:32:10". */
function uhrzeit(observedAt: string): string {
  return observedAt.slice(11, 19);
}

/** Datum + Uhrzeit (UTC) aus einem ISO-Zeitstempel, z. B. "2026-07-05 14:32:10 UTC". */
function datumUhrzeit(iso: string | null): string {
  if (iso === null) {
    return '-';
  }
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

/** Kurzer, einzeiliger Textauszug (redigierte Inhalte, max. 80 Zeichen). */
function auszug(text: string): string {
  const einzeilig = text.replaceAll(/\s+/g, ' ').trim();
  return einzeilig.length > 80 ? `${einzeilig.slice(0, 77)}…` : einzeilig;
}

/** Deutsche Beschreibung eines Events für die Timeline. */
function beschreibeEvent(event: AuditEvent): string {
  const toolName = event.tool?.name ?? 'unbekanntes Tool';
  switch (event.event_type) {
    case 'session.start':
      return beschreibeBeginn(event);
    case 'session.end':
      return 'Session beendet';
    case 'prompt.user': {
      const text = event.prompt?.text_redacted;
      return text !== undefined && text !== ''
        ? `User-Prompt eingereicht: „${auszug(text)}“`
        : 'User-Prompt eingereicht';
    }
    case 'assistant.message': {
      const text = event.message?.text_redacted;
      return text !== undefined && text !== ''
        ? `Assistant-Antwort angezeigt: „${auszug(text)}“`
        : 'Assistant-Antwort angezeigt';
    }
    case 'assistant.reasoning': {
      // EHRLICH: vom Agenten AUSGEGEBENES Reasoning (Modell-Ausgabe, redigiert) —
      // KEINE internen Gedanken des Modells.
      const text = event.reasoning?.text_redacted;
      return text !== undefined && text !== ''
        ? `Vom Agenten ausgegebenes Reasoning erfasst (Modell-Ausgabe, keine internen Gedanken): „${auszug(text)}“`
        : 'Vom Agenten ausgegebenes Reasoning erfasst (Modell-Ausgabe, keine internen Gedanken)';
    }
    case 'tool.pre':
      return `Tool-Aufruf geplant: ${toolName}`;
    case 'tool.post':
      return `Tool ausgeführt: ${toolName}`;
    case 'tool.error':
      return `Tool-Fehler: ${toolName}`;
    case 'policy.decision':
      return beschreibeEntscheidung(event);
    case 'redaction.applied':
      return 'Redaktion angewendet (Secret-Fund redigiert)';
    case 'export.created':
      return 'Export erzeugt';
    case 'subagent.start':
      return 'Subagent gestartet';
    case 'subagent.stop':
      return 'Subagent beendet';
    case 'task.created':
      return 'Aufgabe erstellt';
    case 'task.completed':
      return 'Aufgabe abgeschlossen';
    case 'approval.requested':
      return `Freigabe angefragt: ${toolName}`;
    case 'approval.granted':
      return `Freigabe erteilt: ${toolName}`;
    case 'approval.blocked':
      return isApprovalRequest(event)
        ? `Freigabe angefragt: ${toolName}`
        : `Freigabe abgelehnt: ${toolName}`;
  }
}

/** Beschreibt den Beginn einer Sitzung nach dem gemeldeten Anlass. */
function beschreibeBeginn(event: AuditEvent): string {
  const wer = `(Agent: ${event.agent.name}, Modell: ${event.agent.model})`;
  const folge = event.start?.continues;
  const anschluss = folge === undefined ? '' : `, Fortsetzung der Akte ${folge.folder}`;
  switch (event.start?.source) {
    case 'compact':
      return `Gespräch verdichtet, Sitzung läuft weiter ${wer}${anschluss}`;
    case 'resume':
      return `Session fortgesetzt ${wer}${anschluss}`;
    case 'clear':
      return `Session nach dem Leeren des Gesprächs gestartet ${wer}${anschluss}`;
    case 'fork':
      return `Session als Abzweigung gestartet ${wer}${anschluss}`;
    default:
      return `Session gestartet ${wer}${anschluss}`;
  }
}

/** Beschreibt eine Regelprüfung; ältere Akten führen die Aktion nicht am Ereignis. */
function beschreibeEntscheidung(event: AuditEvent): string {
  const policy = event.policy;
  switch (policy?.action) {
    case undefined:
      return 'Policy-Entscheidung protokolliert';
    case 'allow':
      return 'Regelprüfung ohne Einwand';
    case 'flag':
      return 'Von einer Regel vermerkt';
    case 'ask':
      return policy.enforced
        ? 'Von AuditWall zur Freigabe vorgelegt'
        : 'Regel verlangt eine Freigabe, ohne Wirkung auf die Ausführung';
    case 'block':
      return policy.enforced
        ? 'Von AuditWall gesperrt'
        : 'Regel verlangt eine Sperre, ohne Wirkung auf die Ausführung';
  }
}

/**
 * Baut den Erfassungsgrad-Abschnitt: welcher Adapter die Session
 * aufgezeichnet hat, welche Ereignisarten in DIESER Session real erfasst wurden
 * (belegbar aus den tatsächlich protokollierten Events) und ein ehrlicher
 * Hinweis zur Abdeckung des Adapters. Für Codex weist der Hinweis ausdrücklich
 * aus, dass die Abdeckung geringer ist als bei Claude. Der
 * Abschnitt schließt mit einer Leerzeile ab.
 */
function erfassungsgradAbschnitt(events: AuditEvent[], manifest: SessionManifest): string[] {
  const coverage = adapterCoverage(manifest.session.agent.name);
  // Real erfasste Ereignisarten aus den tatsächlichen Events ableiten
  // (deterministisch sortiert) — NICHT aus einer angenommenen Liste.
  const erfassteArten = [...new Set(events.map((e) => e.event_type))].sort();

  const zeilen: string[] = [];
  zeilen.push('## Erfassungsgrad');
  zeilen.push('');
  zeilen.push(`- Adapter: ${coverage.label} (Agent-Kennung \`${coverage.agent}\`)`);
  zeilen.push(
    `- In dieser Session real erfasste Ereignisarten: ${
      erfassteArten.length > 0 ? erfassteArten.join(', ') : '-'
    }`,
  );
  zeilen.push(`- Hinweis: ${coverage.hinweis}`);
  if (coverage.nichtErfasst.length > 0) {
    zeilen.push('- Nicht (verlässlich) erfasst:');
    for (const punkt of coverage.nichtErfasst) {
      zeilen.push(`  - ${punkt}`);
    }
  }
  zeilen.push('');
  return zeilen;
}

/** Tabelle mit den Angaben zur Session. */
function stammdaten(manifest: SessionManifest): string[] {
  const zeilen: string[] = [];
  zeilen.push('| Feld | Wert |');
  zeilen.push('| --- | --- |');
  zeilen.push(
    `| Agent | ${manifest.session.agent.name} (Version: ${manifest.session.agent.version}) |`,
  );
  zeilen.push(`| Modell | ${manifest.session.agent.model} |`);
  zeilen.push(`| Session-ID | ${manifest.session.session_id} |`);
  zeilen.push(`| Workspace | ${manifest.workspace} |`);
  zeilen.push(`| Arbeitsverzeichnis | ${manifest.session.cwd} |`);
  zeilen.push(`| Gestartet | ${datumUhrzeit(manifest.session.started_at)} |`);
  zeilen.push(`| Beendet | ${datumUhrzeit(manifest.session.ended_at)} |`);
  zeilen.push(
    `| Redaktionsmodus | ${REDACTION_MODE_LABELS[manifest.redaction_mode] ?? String(manifest.redaction_mode)} |`,
  );
  zeilen.push(`| Schema-Version | ${manifest.schema_version} |`);
  zeilen.push(`| Tool-Version | ${manifest.tool_version} |`);
  zeilen.push(`| Maschine (pseudonymisiert) | ${manifest.machine_name} |`);
  return zeilen;
}

/**
 * `session.md` einer laufenden Sitzung. Die Timeline entsteht erst beim Abschluss oder
 * auf Abruf: Sie nach jeder Aktion neu zu schreiben, würde den Agenten mit wachsender
 * Akte immer länger aufhalten.
 */
export function generateOpenSessionMd(manifest: SessionManifest): string {
  return [
    `# Audit-Session ${manifest.session.session_id}`,
    '',
    '> Diese Sitzung ist noch nicht abgeschlossen. Ihre Ereignisse stehen laufend in `events.jsonl`.',
    '> Die Timeline entsteht hier beim Ende der Sitzung oder mit `auditwall report <session>`.',
    '',
    ...stammdaten(manifest),
    '',
  ].join('\n');
}

/**
 * Erzeugt den Inhalt von `session.md` aus Events und Manifest:
 * Kopfbereich mit Session-Metadaten, Timeline (Uhrzeit + Beschreibung pro
 * Event, Risiko-Hinweise ab Stufe „mittel"), Erfassungsgrad-Hinweis (ehrlich
 * pro Adapter) und Fußzeile mit Integritätsstatus.
 */
export function generateSessionMd(
  events: AuditEvent[],
  manifest: SessionManifest,
  options: SessionMdOptions = {},
): string {
  const status: HashChainStatus = options.hashChainStatus ?? 'nicht geprüft';
  const zeilen: string[] = [];

  zeilen.push(`# Audit-Session ${manifest.session.session_id}`);
  zeilen.push('');
  zeilen.push(
    '> Diese Datei ist ein Derivat aus `events.jsonl` und `manifest.json` und nicht Teil der Hash-Kette.',
  );
  zeilen.push(
    '> Beweiskraft haben `events.jsonl`, `hash-chain.jsonl` und `manifest.json`: prüfbar mit `auditwall verify`.',
  );
  zeilen.push('');
  if (manifest.finalized_at === null) {
    zeilen.push(
      '> Zwischenstand: Die Sitzung war noch nicht abgeschlossen. Neuere Ereignisse stehen nur in `events.jsonl`.',
    );
    zeilen.push('');
  }
  zeilen.push(...stammdaten(manifest));
  zeilen.push('');
  zeilen.push('## Timeline');
  zeilen.push('');

  if (events.length === 0) {
    zeilen.push('_Noch keine Events aufgezeichnet._');
  }
  for (const event of events) {
    zeilen.push(`- **${uhrzeit(event.time.observed_at)}**: ${beschreibeEvent(event)}`);
    if (event.explanation.summary !== '') {
      zeilen.push(`  - Erklärung: ${event.explanation.summary}`);
    }
    if (
      event.risk.level === 'medium' ||
      event.risk.level === 'high' ||
      event.risk.level === 'critical'
    ) {
      const signale = event.risk.signals.length > 0 ? ` (${event.risk.signals.join(', ')})` : '';
      zeilen.push(`  - ⚠️ Risiko: ${RISK_LABELS[event.risk.level]}${signale}`);
    }
  }

  zeilen.push('');
  zeilen.push('## Integrität');
  zeilen.push('');
  zeilen.push(`- Events: ${events.length}`);
  zeilen.push(`- Hash-Kette: ${status}`);
  zeilen.push('');
  zeilen.push(...erfassungsgradAbschnitt(events, manifest));
  zeilen.push('---');
  zeilen.push('');
  zeilen.push(
    '_Erstellt lokal durch AuditWall. Es wurden keine Daten übertragen. ' +
      'Die Akte zeigt beobachtbare Handlungen. Die internen Gedanken des Modells zeigt sie nicht._',
  );
  zeilen.push('');

  return zeilen.join('\n');
}
