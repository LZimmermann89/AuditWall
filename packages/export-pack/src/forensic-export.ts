/**
 * Forensik-/SIEM-Export — ECS-kompatibles JSONL + Hash-Manifest.
 *
 * Jedes Audit-Event wird auf Feldnamen nach Elastic Common Schema (ECS)
 * abgebildet (`@timestamp`, `event.action`, `event.category`, `process.command_line`,
 * `file.path`, `agent.name` …). Ausgabe: EINE JSON-Zeile je Event (JSONL), plus
 * ein Hash-Manifest als FESTER Bestandteil (SHA-256 je Zeile UND über die
 * gesamte Datei), damit ein SIEM-Empfänger die Integrität prüfen kann.
 *
 * Injektionssicherheit: alle Feldwerte werden über `JSON.stringify` serialisiert
 * — Anführungszeichen, Backslashes, Zeilenumbrüche und Steuerzeichen werden
 * dabei escaped. Ein (redigierter) Kommando- oder Pfadinhalt kann so weder die
 * JSONL-Zeile verlassen noch ein fremdes ECS-Feld unterschieben (Rohinhalte
 * landen ausschließlich als String-WERTE, nie als Schlüssel/Struktur).
 *
 * CEF und OTel-Spans (OTel = das offene Beobachtbarkeits-Framework) werden nicht
 * erzeugt (siehe {@link FORENSIC_OTHER_FORMATS}).
 *
 * Deterministisch: KEIN Date.now() — Zeit kommt aus den Event-Daten. Linear in
 * der Eventzahl (kein O(n²)).
 */

import { createHash } from 'node:crypto';

import {
  isApprovalDenial,
  isApprovalRequest,
  type AuditEvent,
  type SessionManifest,
} from '@auditwall/audit-store';

import { extractDateipfad, extractKommando, extractMcpServer } from './report-model.js';

/** Dateiname des ECS-JSONL im Export. */
export const ECS_JSONL_FILENAME = 'forensik-ecs.jsonl';

/** Dateiname des Hash-Manifests im Export. */
export const ECS_HASH_MANIFEST_FILENAME = 'forensik-ecs.hash-manifest.json';

/** Dateiname der Feld-Mapping-Dokumentation im Export. */
export const ECS_MAPPING_FILENAME = 'forensik-ecs.FELD-MAPPING.md';

/**
 * ECS `event.category` je Event-Typ (Array, wie in ECS üblich).
 * Unbekannte Typen erhalten keine Kategorie.
 */
const ECS_CATEGORY: Partial<Record<AuditEvent['event_type'], string[]>> = {
  'session.start': ['session'],
  'session.end': ['session'],
  'tool.pre': ['process'],
  'tool.post': ['process'],
  'tool.error': ['process'],
  'policy.decision': ['configuration'],
  'approval.requested': ['iam'],
  'approval.blocked': ['iam'],
  'approval.granted': ['iam'],
  'redaction.applied': ['file'],
  'export.created': ['file'],
};

/** ECS `event.type` je Event-Typ; Freigaben und Regelprüfungen stehen in {@link ecsType}. */
const ECS_TYPE: Partial<Record<AuditEvent['event_type'], string[]>> = {
  'session.start': ['start'],
  'session.end': ['end'],
  'tool.pre': ['info'],
  'tool.post': ['change'],
  'tool.error': ['error'],
  'approval.granted': ['allowed'],
};

/** Hat dieses Ereignis die Ausführung nachweislich verhindert? */
function istVerweigerung(event: AuditEvent): boolean {
  return (
    isApprovalDenial(event) || (event.policy?.action === 'block' && event.policy.enforced === true)
  );
}

/** ECS `event.type`. */
function ecsType(event: AuditEvent): string[] | undefined {
  if (istVerweigerung(event)) return ['denied'];
  if (isApprovalRequest(event)) return ['info'];
  return ECS_TYPE[event.event_type];
}

/**
 * ECS `event.outcome`. Eine Planung, eine Bitte um Freigabe und eine Regelprüfung
 * ohne Sperre haben noch keinen Ausgang; ECS sieht dafür `unknown` vor.
 */
function ecsOutcome(event: AuditEvent): 'success' | 'failure' | 'unknown' {
  if (event.event_type === 'tool.error' || istVerweigerung(event)) return 'failure';
  if (
    event.event_type === 'tool.pre' ||
    event.event_type === 'policy.decision' ||
    isApprovalRequest(event)
  ) {
    return 'unknown';
  }
  return 'success';
}

/** ECS `event.kind`. Ein Policy-Ereignis mit Regelbezug ist eine „Alert“. */
function ecsKind(event: AuditEvent): string {
  if (isApprovalDenial(event)) return 'alert';
  if (event.event_type === 'policy.decision' && event.risk.level !== 'none') return 'alert';
  return 'event';
}

/** JSON-serialisierbarer ECS-Datensatz (verschachtelt). */
type EcsRecord = Record<string, unknown>;

/**
 * Bildet ein einzelnes Event auf einen ECS-Datensatz ab. `sequence` ist der
 * 0-basierte Index in der Event-Liste (ECS `event.sequence`).
 */
export function toEcsRecord(
  event: AuditEvent,
  manifest: SessionManifest,
  sequence: number,
): EcsRecord {
  const typ = ecsType(event);
  const rec: EcsRecord = {
    '@timestamp': event.time.observed_at,
    ecs: { version: '8.11.0' },
    event: {
      kind: ecsKind(event),
      action: event.event_type,
      id: event.event_id,
      sequence,
      module: 'auditwall',
      dataset: 'auditwall.audit',
      ...(ECS_CATEGORY[event.event_type] !== undefined
        ? { category: ECS_CATEGORY[event.event_type] }
        : {}),
      ...(typ !== undefined ? { type: typ } : {}),
      outcome: ecsOutcome(event),
    },
    agent: {
      name: event.agent.name,
      version: event.agent.version,
      type: 'auditwall-adapter',
    },
    host: { name: manifest.machine_name },
    labels: {
      session_id: event.session.session_id,
      workspace: manifest.workspace,
      model: event.agent.model,
      risk_level: event.risk.level,
    },
    message: event.explanation.summary,
  };

  if (event.time.duration_ms !== undefined) {
    // ECS erwartet event.duration in Nanosekunden.
    (rec['event'] as Record<string, unknown>)['duration'] = event.time.duration_ms * 1_000_000;
  }

  const kommando = extractKommando(event);
  const dateipfad = extractDateipfad(event);
  if (event.tool !== undefined) {
    const process: Record<string, unknown> = { title: event.tool.name };
    if (kommando !== undefined) {
      process['command_line'] = kommando;
    }
    rec['process'] = process;
    const mcpServer = extractMcpServer(event);
    if (mcpServer !== undefined) {
      rec['service'] = { name: mcpServer, type: 'mcp' };
    }
  }
  if (dateipfad !== undefined) {
    rec['file'] = { path: dateipfad };
  }
  const eigene: Record<string, unknown> = {};
  if (event.risk.level !== 'none' || event.risk.signals.length > 0) {
    eigene['risk'] = {
      level: event.risk.level,
      score: event.risk.score,
      signals: event.risk.signals,
    };
  }
  if (event.policy !== undefined) eigene['policy'] = event.policy;
  if (event.start !== undefined) eigene['start'] = event.start;
  if (event.tool?.use_id !== undefined) eigene['tool_use_id'] = event.tool.use_id;
  if (Object.keys(eigene).length > 0) rec['auditwall'] = eigene;
  return rec;
}

/** Ergebnis des Forensik-Exports. */
export interface ForensicExport {
  /** ECS-JSONL (eine Zeile je Event, mit abschließendem Zeilenumbruch). */
  jsonl: string;
  /** Hash-Manifest (JSON) über Zeilen und Gesamtdatei. */
  hashManifest: string;
  /** Deutsche Feld-Mapping-Dokumentation (Markdown). */
  mapping: string;
  /** Anzahl exportierter Zeilen. */
  lineCount: number;
}

function sha256Hex(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * Baut den vollständigen Forensik-Export aus Events + Manifest.
 *
 * Das Hash-Manifest enthält:
 *   - `algorithm`: "sha256",
 *   - `file`: Dateiname des JSONL,
 *   - `line_count`,
 *   - `file_sha256`: Hash über die GESAMTE JSONL-Datei (Bytes),
 *   - `lines`: je Zeile `{ n, sha256 }` (1-basiert).
 */
export function buildForensicExport(
  events: readonly AuditEvent[],
  manifest: SessionManifest,
): ForensicExport {
  const zeilen: string[] = [];
  const lineHashes: { n: number; sha256: string }[] = [];

  events.forEach((event, i) => {
    // JSON.stringify escaped alle Sonderzeichen — kein Zeilenumbruch, kein
    // unescaptes Anführungszeichen kann die JSONL-Zeile verlassen.
    const zeile = JSON.stringify(toEcsRecord(event, manifest, i));
    zeilen.push(zeile);
    lineHashes.push({ n: i + 1, sha256: sha256Hex(Buffer.from(zeile, 'utf8')) });
  });

  const jsonl = zeilen.length > 0 ? `${zeilen.join('\n')}\n` : '';
  const fileHash = sha256Hex(Buffer.from(jsonl, 'utf8'));

  const hashManifest = `${JSON.stringify(
    {
      algorithm: 'sha256',
      file: ECS_JSONL_FILENAME,
      line_count: zeilen.length,
      file_sha256: fileHash,
      lines: lineHashes,
      note:
        'Integritätsnachweis: sha256 je Zeile und über die Gesamtdatei. ' +
        'Lokal erzeugt, keine Datenübertragung.',
    },
    null,
    2,
  )}\n`;

  return {
    jsonl,
    hashManifest,
    mapping: forensicFieldMappingMarkdown(),
    lineCount: zeilen.length,
  };
}

/** Hinweis zu Formaten, die AuditWall nicht erzeugt. */
export const FORENSIC_OTHER_FORMATS =
  'CEF (Common Event Format) und OTel-Spans erzeugt AuditWall nicht. Die Felder der ' +
  'Tabelle oben kannst du in deinem SIEM auf CEF-Schlüssel oder OTel-Attribute abbilden.';

/** Zeilen der Feld-Mapping-Tabelle (Quelle → ECS → Hinweis). */
const FIELD_MAPPING: ReadonlyArray<[string, string, string]> = [
  ['time.observed_at', '@timestamp', 'Beobachtungszeitpunkt (ISO-8601 UTC).'],
  ['event_type', 'event.action', 'Normalisierter Ereignistyp (z. B. tool.post).'],
  ['(abgeleitet)', 'event.category', 'ECS-Kategorie je Typ (process, session, iam …).'],
  ['(abgeleitet)', 'event.kind', 'event oder alert (auffällige Regelprüfungen, Ablehnungen).'],
  [
    '(abgeleitet)',
    'event.outcome',
    'failure bei Fehler, Sperre und Ablehnung; unknown, solange der Ausgang offen ist.',
  ],
  ['event_id', 'event.id', 'Eindeutige Event-ID (ULID).'],
  ['(Index)', 'event.sequence', '0-basierte Reihenfolge in der Session.'],
  ['time.duration_ms', 'event.duration', 'Dauer in Nanosekunden (ms × 1e6).'],
  ['agent.name/version', 'agent.name / agent.version', 'Aufzeichnender Agent.'],
  ['agent.model', 'labels.model', 'Verwendetes KI-Modell.'],
  ['machine_name', 'host.name', 'Pseudonymisierter Maschinenname (kein Klartext).'],
  ['session.session_id', 'labels.session_id', 'Session-Kennung.'],
  ['tool.name', 'process.title / service.name', 'Werkzeug bzw. MCP-Servername (mcp__<server>__…).'],
  ['tool.input_redacted.command', 'process.command_line', 'Redigiertes Shell-Kommando.'],
  ['tool.input_redacted.file_path', 'file.path', 'Redigierter Dateipfad.'],
  ['risk.*', 'auditwall.risk.*', 'Risikostufe/-score/-signale (herstellereigenes Feld).'],
  ['policy.*', 'auditwall.policy.*', 'Aktion der Regelprüfung und ob sie bindend war.'],
  [
    'start.*',
    'auditwall.start.*',
    'Anlass des Sitzungsbeginns und die Akte, an die er anschließt.',
  ],
  ['tool.use_id', 'auditwall.tool_use_id', 'Kennung des Werkzeugaufrufs (verbindet Ereignisse).'],
  ['explanation.summary', 'message', 'Menschenlesbare Kurzbeschreibung.'],
];

/** Erzeugt die deutsche Feld-Mapping-Dokumentation (Markdown). */
export function forensicFieldMappingMarkdown(): string {
  const zeilen: string[] = [
    '# Forensik-/SIEM-Export: Feld-Mapping (ECS)',
    '',
    'Dieser Export bildet die Audit-Events auf **Elastic Common Schema (ECS)** ab.',
    'Jede Zeile in `' + ECS_JSONL_FILENAME + '` ist ein eigenständiger JSON-Datensatz (JSONL).',
    '',
    '## Integrität',
    '',
    'Die Datei `' +
      ECS_HASH_MANIFEST_FILENAME +
      '` enthält einen SHA-256-Hash je Zeile und über die Gesamtdatei.',
    'So kann ein SIEM-Empfänger prüfen, ob die Daten unverändert sind.',
    '',
    '## Mapping',
    '',
    '| Quelle (Audit-Event) | ECS-Feld | Hinweis |',
    '| --- | --- | --- |',
  ];
  for (const [quelle, ecs, hinweis] of FIELD_MAPPING) {
    zeilen.push(`| \`${quelle}\` | \`${ecs}\` | ${hinweis.replaceAll('|', '\\|')} |`);
  }
  zeilen.push('', '## Andere Formate', '', FORENSIC_OTHER_FORMATS, '');
  zeilen.push(
    '---',
    '',
    '_Dieser Export wurde lokal erstellt. Es wurden keine Daten übertragen._',
    '',
  );
  return zeilen.join('\n');
}
