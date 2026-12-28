/**
 * Team-Aggregation (Feature A) — REINE, headless-testbare Aggregations-Logik.
 *
 * Nimmt eine Liste bereits eingelesener Audit-Packs (als Rohbytes + Label) und
 * verdichtet sie zu einem strukturierten Team-Aggregat. Für JEDES Pack wird
 * {@link verifyAuditPack} ausgeführt (fail-closed):
 *   - GÜLTIG   → Manifest (+ events/redactions) werden extrahiert und gezählt,
 *   - UNGÜLTIG / nicht verankert / unlesbar → das Pack wird als solches GELISTET
 *     und NIEMALS stillschweigend in die Zählungen aufgenommen. Manipulation
 *     bleibt sichtbar (tamper-evident).
 *
 * ETHOS (nicht verhandelbar): Diese Aggregation läuft AUSSCHLIESSLICH über
 * bereits gelesene Bytes — sie öffnet KEINE Datei, KEINEN Port, KEIN Netz und
 * liest KEINE Uhr. Dadurch ist sie vollständig deterministisch (zwei Läufe über
 * dieselbe Eingabe liefern dasselbe Aggregat) und ohne Prozess-Tricks testbar.
 * Das Datei-IO (Ordner scannen, Bytes lesen) macht ausschließlich der Aufrufer
 * (die CLI `auditwall team`).
 *
 * GRENZE: Der Signer-Fingerprint ist nur so stark wie
 * seine OUT-OF-BAND-Verankerung. Eine gültige Signatur belegt nur den
 * Schlüsselbesitz; „vertrauenswürdig“ ist ein Signer erst, wenn sein
 * Fingerprint über einen zweiten Kanal bestätigt wurde (Trust-Map). Ohne
 * Trust-Map ist jeder Signer `trusted: false` (unbekannt) — nie stillschweigend
 * vertraut.
 */

import {
  sessionManifestSchema,
  summarizeActions,
  wasPrevented,
  type AuditEvent,
  type SessionManifest,
} from '@auditwall/audit-store';

import {
  parseEventsSafe,
  parseJsonlSafe,
  riskanteAktionen,
  summarizeActivity,
  zaehleFreigaben,
} from './report-model.js';
import { verifyAuditPackFromMap } from './verify-pack.js';
import { readZipToMap } from './zip-reader.js';

const MANIFEST_FILE = 'manifest.json';
const EVENTS_FILE = 'events.jsonl';
const REDACTIONS_FILE = 'redactions.jsonl';
const POLICY_DECISIONS_FILE = 'policy-decisions.jsonl';

/** Ein bereits eingelesenes Pack (Rohbytes) mit Anzeigename. */
export interface PackSource {
  /** Anzeige-Label (z. B. Dateiname) — nur zur Ausgabe/Meldung, nie zum Öffnen. */
  label: string;
  /** Rohbytes der `.zip`-Datei. */
  bytes: Uint8Array;
}

/** Optionen für {@link aggregateTeam}. */
export interface AggregateTeamOptions {
  /**
   * Vertrauens-Map: normalisierter Signer-Fingerprint → Klartext-Name. Ein
   * Signer gilt nur als vertrauenswürdig, wenn sein Fingerprint hier steht
   * (Anker aus einem ZWEITEN Kanal, out-of-band). Fehlt die Map, ist jeder
   * Signer unbekannt (`trusted: false`).
   */
  trust?: ReadonlyMap<string, string>;
}

/** Kennzahlen einer Menge von Sessions (pro Pack, pro Maschine+Projekt, gesamt). */
export interface TeamMetrics {
  /** Anzahl gezählter Sessions (Packs). */
  sessions: number;
  /** Protokollierte Ereignisse (aus events.jsonl). */
  events: number;
  /** Datei-Änderungen (Write/Edit/…). */
  filesChanged: number;
  /** Ausgeführte Shell-Kommandos (Bash). */
  commandsRun: number;
  /** Auffällige Aktionen: ab Stufe „mittel“, gesperrt oder abgelehnt. */
  riskyActions: number;
  /** Davon nachweislich gesperrt oder abgelehnt. */
  blockedActions: number;
  /** Aktionen, vor denen um Freigabe gebeten wurde. */
  approvalRequests: number;
  /** Automatisch unkenntlich gemachte Angaben (Zeilen in redactions.jsonl). */
  redactions: number;
}

/** Ergebnis der Aggregation eines EINZELNEN, gültigen Packs. */
export interface AggregatedPack {
  /** Anzeige-Label (Dateiname). */
  label: string;
  /** Pseudonymisierter Maschinenname (sha256:… — nie der Klartext-Hostname). */
  machineName: string;
  /** Projekt/Workspace. */
  workspace: string;
  /** Session-ID. */
  sessionId: string;
  /** Name des KI-Agenten (z. B. „claude-code“). */
  agentName: string;
  /** Modellbezeichnung. */
  agentModel: string;
  /** Start (ISO-UTC). */
  startedAt: string;
  /** Ende (ISO-UTC) oder null bei offener Session. */
  endedAt: string | null;
  /** true, wenn die Session finalisiert (versiegelt) ist. */
  finalized: boolean;
  /** Signer-Fingerprint (aus public-key.pem im Pack), falls vorhanden. */
  fingerprint: string | undefined;
  /** Kennzahlen dieser Session. */
  metrics: TeamMetrics;
  /**
   * Nicht-fatale, Hinweise aus der Pack-Prüfung (z. B. offene, nicht
   * versiegelte Session — die Belege sind dann NICHT tamper-evident).
   */
  warnings: string[];
}

/** Ein VERWORFENES Pack: ungültig, nicht verankert oder unlesbar — nie gezählt. */
export interface RejectedPack {
  /** Anzeige-Label (Dateiname). */
  label: string;
  /** Deutsche, Begründung, warum das Pack verworfen wurde. */
  reason: string;
  /**
   * Fingerprint, FALLS er trotz Ungültigkeit ermittelbar war — er wird gezeigt,
   * damit ein manipuliertes Pack einem Schlüssel zugeordnet werden kann, aber er
   * fließt NICHT in die Vertrauens-/Zähl-Auswertung ein.
   */
  fingerprint: string | undefined;
}

/** Rollup je Maschine + Projekt. */
export interface MachineProjectRollup {
  machineName: string;
  workspace: string;
  metrics: TeamMetrics;
  /** Frühester Session-Start (ISO-UTC) oder null. */
  earliest: string | null;
  /** Spätestes Session-Ende bzw. -Start (ISO-UTC) oder null. */
  latest: string | null;
  /** Beteiligte Signer-Fingerprints (sortiert, entdoppelt). */
  fingerprints: string[];
}

/** Vertrauens-/Zuordnungs-Status eines Signers. */
export interface SignerInfo {
  /** Signer-Fingerprint (sha256:…). */
  fingerprint: string;
  /** true nur, wenn der Fingerprint out-of-band in der Trust-Map verankert ist. */
  trusted: boolean;
  /** Klartext-Name aus der Trust-Map oder null (unbekannt). */
  name: string | null;
  /** Anzahl GÜLTIGER Packs, die dieser Signer signiert hat. */
  packs: number;
  /** Beteiligte (pseudonymisierte) Maschinen (sortiert, entdoppelt). */
  machines: string[];
}

/** Das vollständige, deterministische Team-Aggregat. */
export interface TeamAggregate {
  /** Anzahl geprüfter Packs insgesamt. */
  packsTotal: number;
  /** Davon gültig (gezählt). */
  packsValid: number;
  /**
   * Davon gültig, ABER aus einer offenen (nicht finalisierten/versiegelten)
   * Session — diese Packs sind NICHT tamper-evident (kein signierter
   * Längenanker, keine verankerten Datei-Hashes; nachträglich veränder-/
   * ergänzbar). Sie sind in `packsValid`/`totals` enthalten, aber hier separat
   * ausgewiesen, damit der Vorbehalt sichtbar bleibt (fail-closed/ehrliche
   * Grenzen). Die betroffenen Packs stehen mit `finalized === false` und ihren
   * `warnings` in {@link validPacks}.
   */
  packsOpen: number;
  /** Davon verworfen (gelistet, NICHT gezählt). */
  packsRejected: number;
  /** Distinkte, pseudonymisierte Maschinen (nur gültige Packs), sortiert. */
  machines: string[];
  /** Distinkte Projekte/Workspaces (nur gültige Packs), sortiert. */
  projects: string[];
  /** Zeitspanne über alle gültigen Sessions (ISO-UTC) oder null. */
  timespan: { earliest: string | null; latest: string | null };
  /** Summen über alle gültigen Packs. */
  totals: TeamMetrics;
  /** Rollups je Maschine+Projekt, sortiert. */
  rollups: MachineProjectRollup[];
  /** Signer-Auswertung (mit Trust-Status), sortiert nach Fingerprint. */
  signers: SignerInfo[];
  /** Alle gültigen Packs (sortiert, deterministisch). */
  validPacks: AggregatedPack[];
  /** Alle verworfenen Packs (sortiert) — sichtbar, nie gezählt. */
  rejectedPacks: RejectedPack[];
}

/** Deterministischer String-Vergleich (stabil, gebietsschema-unabhängig). */
function byString(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Normalisiert einen Fingerprint für den Trust-Abgleich (trim + Kleinschreibung). */
function normalizeFingerprint(fp: string): string {
  return fp.trim().toLowerCase();
}

/** Leere Kennzahlen. */
function emptyMetrics(): TeamMetrics {
  return {
    sessions: 0,
    events: 0,
    filesChanged: 0,
    commandsRun: 0,
    riskyActions: 0,
    blockedActions: 0,
    approvalRequests: 0,
    redactions: 0,
  };
}

/** Addiert `b` auf `a` (in-place). */
function addMetrics(a: TeamMetrics, b: TeamMetrics): void {
  a.sessions += b.sessions;
  a.events += b.events;
  a.filesChanged += b.filesChanged;
  a.commandsRun += b.commandsRun;
  a.riskyActions += b.riskyActions;
  a.blockedActions += b.blockedActions;
  a.approvalRequests += b.approvalRequests;
  a.redactions += b.redactions;
}

/** Zählt Redaktionen als Zeilen in redactions.jsonl (robust gegen kaputte Zeilen). */
function countRedactions(map: Map<string, Buffer>): number {
  const roh = map.get(REDACTIONS_FILE);
  if (roh === undefined) {
    return 0;
  }
  return parseJsonlSafe(roh.toString('utf8')).length;
}

/** Leitet die Session-Kennzahlen aus Events + Redaktionen ab. */
function metricsFromSession(
  events: readonly AuditEvent[],
  policyDecisions: readonly unknown[],
  redactions: number,
): TeamMetrics {
  const activity = summarizeActivity(events);
  const aktionen = summarizeActions(events, { policyDecisions });
  const riskante = riskanteAktionen(aktionen);
  return {
    sessions: 1,
    events: events.length,
    filesChanged: activity.filesChanged,
    commandsRun: activity.commandsRun,
    riskyActions: riskante.length,
    blockedActions: riskante.filter(wasPrevented).length,
    approvalRequests: zaehleFreigaben(aktionen).angefragt,
    redactions,
  };
}

/** Parst das Manifest aus einem Pack (oder null, wenn es fehlt/ungültig ist). */
function parseManifest(map: Map<string, Buffer>): SessionManifest | null {
  const roh = map.get(MANIFEST_FILE);
  if (roh === undefined) {
    return null;
  }
  try {
    const ergebnis = sessionManifestSchema.safeParse(JSON.parse(roh.toString('utf8')));
    return ergebnis.success ? ergebnis.data : null;
  } catch {
    return null;
  }
}

/** Neuer Latest-Wert (ISO-UTC), Maximum zweier optionaler Zeitstempel. */
function maxIso(a: string | null, b: string | null): string | null {
  if (a === null) return b;
  if (b === null) return a;
  return a >= b ? a : b;
}

/** Neuer Earliest-Wert (ISO-UTC), Minimum zweier optionaler Zeitstempel. */
function minIso(a: string | null, b: string | null): string | null {
  if (a === null) return b;
  if (b === null) return a;
  return a <= b ? a : b;
}

/**
 * Verdichtet eine Liste eingelesener Packs zum {@link TeamAggregate}.
 * Deterministisch, fail-closed, ohne Datei-/Netz-/Uhr-Zugriff.
 */
export function aggregateTeam(
  packs: readonly PackSource[],
  options: AggregateTeamOptions = {},
): TeamAggregate {
  const trust = options.trust ?? new Map<string, string>();

  const validPacks: AggregatedPack[] = [];
  const rejectedPacks: RejectedPack[] = [];

  for (const pack of packs) {
    // 1. Archiv EINMAL sicher in den Speicher entpacken. Nur DAS kann werfen
    //    (Zip-Slip/Zip-Bomb/kaputte Offsets) — ein solches Archiv ist ein Grund
    //    zum Verwerfen, kein Grund zum Absturz. Die entpackte Map wird sowohl
    //    für die Prüfung als auch fürs Auslesen von Manifest/Events genutzt, das
    //    Archiv also nur EINMAL dekomprimiert/CRC-geprüft.
    let map: Map<string, Buffer>;
    try {
      map = readZipToMap(pack.bytes);
    } catch (fehler) {
      rejectedPacks.push({
        label: pack.label,
        reason: `Archiv konnte nicht sicher gelesen werden: ${
          fehler instanceof Error ? fehler.message : String(fehler)
        }`,
        fingerprint: undefined,
      });
      continue;
    }

    // 2. Fail-closed prüfen — über die bereits entpackte Map (kein zweites
    //    Entpacken). verifyAuditPackFromMap wirft nicht.
    const ergebnis = verifyAuditPackFromMap(map);

    // 3. UNGÜLTIG / nicht verankert → listen, NICHT zählen (Manipulation sichtbar).
    if (!ergebnis.valid) {
      rejectedPacks.push({
        label: pack.label,
        reason: ergebnis.reason ?? 'Pack-Prüfung fehlgeschlagen (ungültig).',
        fingerprint: ergebnis.fingerprint,
      });
      continue;
    }

    // 4. Gültig → Manifest + Events aus DERSELBEN Map extrahieren.
    const manifest = parseManifest(map);
    if (manifest === null) {
      // Defensiv: sollte bei valid===true nicht vorkommen. Ehrlich verwerfen.
      rejectedPacks.push({
        label: pack.label,
        reason: 'Pack gilt als gültig, aber manifest.json ist nicht lesbar/validierbar.',
        fingerprint: ergebnis.fingerprint,
      });
      continue;
    }

    const events = parseEventsSafe(map.get(EVENTS_FILE)?.toString('utf8'));
    const redactions = countRedactions(map);
    const entscheidungen = parseJsonlSafe(map.get(POLICY_DECISIONS_FILE)?.toString('utf8'));
    const metrics = metricsFromSession(events, entscheidungen, redactions);

    validPacks.push({
      label: pack.label,
      machineName: manifest.machine_name,
      workspace: manifest.workspace,
      sessionId: manifest.session.session_id,
      agentName: manifest.session.agent.name,
      agentModel: manifest.session.agent.model,
      startedAt: manifest.session.started_at,
      endedAt: manifest.session.ended_at,
      finalized: manifest.finalized_at !== null,
      fingerprint: ergebnis.fingerprint,
      metrics,
      warnings: [...ergebnis.warnings],
    });
  }

  // Deterministisch sortieren.
  validPacks.sort(
    (a, b) =>
      byString(a.machineName, b.machineName) ||
      byString(a.workspace, b.workspace) ||
      byString(a.sessionId, b.sessionId) ||
      byString(a.label, b.label),
  );
  rejectedPacks.sort((a, b) => byString(a.label, b.label) || byString(a.reason, b.reason));

  // Rollups je Maschine+Projekt.
  const rollupMap = new Map<string, MachineProjectRollup>();
  const fingerprintSets = new Map<string, Set<string>>();
  for (const p of validPacks) {
    const schluessel = `${p.machineName}\0${p.workspace}`;
    let rollup = rollupMap.get(schluessel);
    if (rollup === undefined) {
      rollup = {
        machineName: p.machineName,
        workspace: p.workspace,
        metrics: emptyMetrics(),
        earliest: null,
        latest: null,
        fingerprints: [],
      };
      rollupMap.set(schluessel, rollup);
      fingerprintSets.set(schluessel, new Set<string>());
    }
    addMetrics(rollup.metrics, p.metrics);
    rollup.earliest = minIso(rollup.earliest, p.startedAt);
    rollup.latest = maxIso(rollup.latest, p.endedAt ?? p.startedAt);
    if (p.fingerprint !== undefined) {
      (fingerprintSets.get(schluessel) as Set<string>).add(p.fingerprint);
    }
  }
  const rollups = [...rollupMap.entries()]
    .map(([schluessel, rollup]) => ({
      ...rollup,
      fingerprints: [...(fingerprintSets.get(schluessel) as Set<string>)].sort(byString),
    }))
    .sort((a, b) => byString(a.machineName, b.machineName) || byString(a.workspace, b.workspace));

  // Signer-Auswertung mit Trust-Status.
  const signerMap = new Map<string, { packs: number; machines: Set<string> }>();
  for (const p of validPacks) {
    if (p.fingerprint === undefined) {
      continue;
    }
    let eintrag = signerMap.get(p.fingerprint);
    if (eintrag === undefined) {
      eintrag = { packs: 0, machines: new Set<string>() };
      signerMap.set(p.fingerprint, eintrag);
    }
    eintrag.packs += 1;
    eintrag.machines.add(p.machineName);
  }
  const signers: SignerInfo[] = [...signerMap.entries()]
    .map(([fingerprint, eintrag]) => {
      const name = trust.get(normalizeFingerprint(fingerprint));
      return {
        fingerprint,
        trusted: name !== undefined,
        name: name ?? null,
        packs: eintrag.packs,
        machines: [...eintrag.machines].sort(byString),
      };
    })
    .sort((a, b) => byString(a.fingerprint, b.fingerprint));

  // Distinkte Maschinen/Projekte + Zeitspanne + Summen.
  const machines = [...new Set(validPacks.map((p) => p.machineName))].sort(byString);
  const projects = [...new Set(validPacks.map((p) => p.workspace))].sort(byString);
  const totals = emptyMetrics();
  let earliest: string | null = null;
  let latest: string | null = null;
  for (const p of validPacks) {
    addMetrics(totals, p.metrics);
    earliest = minIso(earliest, p.startedAt);
    latest = maxIso(latest, p.endedAt ?? p.startedAt);
  }

  // Offene (nicht versiegelte) Sessions gesondert zählen — sie sind gültig
  // signiert, aber NICHT tamper-evident (siehe TeamAggregate.packsOpen).
  const packsOpen = validPacks.filter((p) => !p.finalized).length;

  return {
    packsTotal: packs.length,
    packsValid: validPacks.length,
    packsOpen,
    packsRejected: rejectedPacks.length,
    machines,
    projects,
    timespan: { earliest, latest },
    totals,
    rollups,
    signers,
    validPacks,
    rejectedPacks,
  };
}

/**
 * Baut eine Trust-Map aus geparstem JSON. Akzeptiert zwei Formen:
 *   1. Objekt-Map:  `{ "sha256:aa:bb:…": "Name der Person/Maschine", … }`
 *   2. Array-Form:  `{ "signers": [ { "fingerprint": "sha256:…", "name": "…" }, … ] }`
 *      bzw. ein blankes Array `[ { fingerprint, name }, … ]`.
 * Fingerprints werden normalisiert (trim + Kleinschreibung). Ungültige Einträge
 * werden übersprungen; wirft nur, wenn die Gesamtstruktur unbrauchbar ist.
 */
export function parseTrustMap(roh: unknown): Map<string, string> {
  const map = new Map<string, string>();

  const addEntry = (fingerprint: unknown, name: unknown): void => {
    if (typeof fingerprint !== 'string' || fingerprint.trim() === '') {
      return;
    }
    const wert = typeof name === 'string' && name.trim() !== '' ? name.trim() : fingerprint.trim();
    map.set(normalizeFingerprint(fingerprint), wert);
  };

  const eintraegeAusArray = (arr: readonly unknown[]): void => {
    for (const eintrag of arr) {
      if (eintrag !== null && typeof eintrag === 'object' && !Array.isArray(eintrag)) {
        const obj = eintrag as Record<string, unknown>;
        addEntry(obj['fingerprint'], obj['name']);
      }
    }
  };

  if (Array.isArray(roh)) {
    eintraegeAusArray(roh);
    return map;
  }
  if (roh !== null && typeof roh === 'object') {
    const obj = roh as Record<string, unknown>;
    if (Array.isArray(obj['signers'])) {
      eintraegeAusArray(obj['signers'] as unknown[]);
      return map;
    }
    // Objekt-Map fingerprint → Name.
    for (const [schluessel, wert] of Object.entries(obj)) {
      addEntry(schluessel, wert);
    }
    return map;
  }
  throw new Error(
    'Trust-Datei hat ein unerwartetes Format. Erwartet: { "sha256:…": "Name", … } ' +
      'oder { "signers": [ { "fingerprint": "sha256:…", "name": "…" }, … ] }.',
  );
}
