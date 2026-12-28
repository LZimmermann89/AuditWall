/**
 * SessionStore — legt Session-Ordner an und schreibt Events
 * append-only mit Hash-Kette.
 *
 * Ordnerstruktur:
 *   <root>/<workspace>/sessions/<YYYY-MM-DD>/<Timestamp>-<agent>-<sessionIdKurz>/
 *     ├── session.md                (Derivat, nicht Teil der Hash-Kette)
 *     ├── events.jsonl              (volle Events inkl. integrity, append-only)
 *     ├── hash-chain.jsonl          ({event_id, prev_event_hash, event_hash})
 *     ├── manifest.json             (sekundäre Nachweise)
 *     ├── policy-decisions.jsonl
 *     ├── redactions.jsonl
 *     ├── evidence/{diffs,snapshots,command-output,redaction-reports}/
 *     └── export/
 *
 * Alle JSONL-Dateien werden mit Flag 'a' (O_APPEND) beschrieben — eine Zeile
 * pro Event, bestehende Zeilen werden nie überschrieben.
 */

import { createHash } from 'node:crypto';
import {
  closeSync,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';

import {
  CONFIG_DIR_NAME,
  DEFAULT_REDACTION_MODE,
  redactionModeSchema,
  resolveAuditRoot,
  type RedactionMode,
} from './config.js';
import {
  appendDateiSicher,
  assertRegulaereDatei,
  ordnerAnlegen,
  writeDateiSicher,
} from './fs-guards.js';
import {
  appendToChain,
  computeEventHash,
  genesisHash,
  verifyChain,
  EVENTS_FILE,
  HASH_CHAIN_FILE,
} from './hash-chain.js';
import { resolveSbomHash } from './sbom.js';
import { generateOpenSessionMd, generateSessionMd } from './session-md.js';
import {
  agentSchema,
  isoUtcTimestampSchema,
  parseEvent,
  parseEventInput,
  SCHEMA_VERSION,
  SHA256_HASH_REGEX,
  type AuditEvent,
  type AuditEventInput,
} from './schema.js';

/** Feste Dateinamen innerhalb eines Session-Ordners. */
export const SESSION_FILES = {
  sessionMd: 'session.md',
  events: EVENTS_FILE,
  hashChain: HASH_CHAIN_FILE,
  manifest: 'manifest.json',
  policyDecisions: 'policy-decisions.jsonl',
  redactions: 'redactions.jsonl',
} as const;

/** Pflicht-Unterordner von `evidence/`. */
export const EVIDENCE_SUBDIRS = [
  'diffs',
  'snapshots',
  'command-output',
  'redaction-reports',
] as const;

/**
 * `evidence/snapshots/raw-vault` als POSIX-Relativpfad — Spiegel von
 * `RAW_VAULT_SUBDIR` aus `@auditwall/redactor` (hier LOKAL dupliziert,
 * damit `@auditwall/audit-store` keine Abhängigkeit zu `redactor` braucht).
 *
 * Der verschlüsselte Rohdaten-Tresor wird NICHT in `manifest.files` verankert:
 * er ist beim redigierten Standard-Export nicht Teil des Packs, ein Datei-Hash
 * würde die autarke Prüfung dort fälschlich brechen (Redaction by default). Sein Inhalt ist verschlüsselt; die Tamper-Evidenz der KLAREN
 * Belege (Diffs/Command-Outputs/Redaktionsberichte) wird über die übrigen
 * evidence-Dateien hergestellt.
 */
const RAW_VAULT_REL_POSIX = 'evidence/snapshots/raw-vault';

/**
 * Sammelt rekursiv alle REGULÄREN Dateien unterhalb von `evidence/` als
 * POSIX-Relativpfade (ab Session-Ordner), OHNE den Rohdaten-Tresor und OHNE
 * Symlinks/Sonderdateien. Deterministisch sortiert. Dient dazu, die Belege in
 * `manifest.files` zu verankern, damit die Ed25519-Signatur über `manifest.json`
 * sie mit abdeckt und jede nachträgliche Änderung an einem Beleg auffällt.
 *
 * Index-/längenbasiert, linear in der Datei-/Ordnerzahl (kein O(n²)).
 */
function collectEvidenceFiles(sessionDir: string): string[] {
  const out: string[] = [];
  const walk = (relPosix: string): void => {
    const absDir = path.join(sessionDir, ...relPosix.split('/'));
    if (!existsSync(absDir)) {
      return;
    }
    const eintraege = readdirSync(absDir, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
    for (const eintrag of eintraege) {
      const kindPosix = `${relPosix}/${eintrag.name}`;
      if (kindPosix === RAW_VAULT_REL_POSIX || kindPosix.startsWith(`${RAW_VAULT_REL_POSIX}/`)) {
        continue; // Rohdaten-Tresor bewusst NICHT verankern (siehe oben).
      }
      if (eintrag.isSymbolicLink()) {
        continue; // Symlinks nie folgen/verankern.
      }
      if (eintrag.isDirectory()) {
        walk(kindPosix);
      } else if (eintrag.isFile()) {
        out.push(kindPosix);
      }
    }
  };
  walk('evidence');
  return out;
}

/** Ergebnis des Netzwerk-Selbsttests (aus `auditwall selftest`). */
export const networkSelftestSchema = z.object({
  ran_at: isoUtcTimestampSchema,
  passed: z.boolean(),
  /** Fehlt in Akten früherer Versionen; dort gilt `passed`. */
  outcome: z.enum(['bestanden', 'fehlgeschlagen', 'unvollstaendig']).optional(),
  details: z.string().optional(),
});

/** Ausgang des Netzwerk-Selbsttests; unvollständig, wenn eine Prüfung nicht laufen konnte. */
export type SelftestOutcome = 'bestanden' | 'fehlgeschlagen' | 'unvollstaendig';

/** Ausgang eines gespeicherten Selbsttests, auch aus Akten früherer Versionen. */
export function selftestOutcome(eintrag: NetworkSelftestResult): SelftestOutcome {
  return eintrag.outcome ?? (eintrag.passed ? 'bestanden' : 'fehlgeschlagen');
}

/** Ergebnis des Netzwerk-Selbsttests. */
export type NetworkSelftestResult = z.infer<typeof networkSelftestSchema>;

/**
 * Schlüssel in `manifest.files`: ein session-relativer POSIX-Pfad ohne
 * Pfadnavigation. Erlaubt sind nur die fünf Top-Level-Dateien und
 * auditor-generierte Belegpfade unter `evidence/…` (ULID-/ASCII-basiert).
 * Verboten sind Backslash, absolute Anteile sowie `.`/`..`-Segmente — damit ein
 * manipuliertes Manifest den fail-closed Datei-Leser nicht aus der Audit-Wurzel
 * herausführen kann (Defense-in-depth zum Leser im Main-Prozess).
 * Der Regex ist linear (kein ReDoS): je Namensteil eine einfache Zeichenklasse,
 * getrennt durch ein literales „/".
 */
const manifestFileKeySchema = z
  .string()
  .min(1)
  .max(1024)
  .regex(
    /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/,
    'Manifest-Dateiname enthält unzulässige Zeichen oder Pfadtrenner.',
  )
  .refine(
    (schluessel) => schluessel.split('/').every((seg) => seg !== '.' && seg !== '..'),
    'Manifest-Dateiname darf keine Pfadnavigation (. oder ..) enthalten.',
  );

/**
 * Zod-Schema für `manifest.json` — die sekundären Nachweise.
 * `sbom_hash` ist `null`, wenn keine SBOM (`sbom.cdx.json`) auffindbar ist.
 * `user_id` ist standardmäßig NICHT erfasst — daher `null`.
 */
export const sessionManifestSchema = z.object({
  schema_version: z.literal(SCHEMA_VERSION),
  workspace: z.string(),
  session: z.object({
    session_id: z.string().min(1),
    agent: agentSchema,
    cwd: z.string(),
    started_at: isoUtcTimestampSchema,
    ended_at: isoUtcTimestampSchema.nullable(),
  }),
  tool_version: z.string(),
  redaction_mode: redactionModeSchema,
  /** Pseudonymisierter Maschinenname: sha256-Präfix des Hostnames, nie der Klartext. */
  machine_name: z.string(),
  /** Nutzerkennung — Default: nicht erfasst (null). */
  user_id: z.null(),
  /** Repo-Hash bei Sessionstart (HEAD-Commit), falls verfügbar. */
  repo_hash: z.string().nullable(),
  /** Hash der Hook-Konfiguration, falls verfügbar. */
  hook_config_hash: z.string().nullable(),
  /** Hash des AuditWall-Builds — befüllt ab Release-Builds. */
  build_hash: z.string().nullable(),
  /**
   * SBOM-Hash (`sha256:<hex>`) der bei diesem Build erzeugten CycloneDX-SBOM;
   * `null`, wenn keine SBOM auffindbar war.
   */
  sbom_hash: z.string().regex(SHA256_HASH_REGEX).nullable(),
  /** Ergebnis des Netzwerk-Selbsttests, falls durchgeführt. */
  network_selftest: networkSelftestSchema.nullable(),
  created_at: isoUtcTimestampSchema,
  finalized_at: isoUtcTimestampSchema.nullable(),
  /** SHA-256-Hashes der Session-Dateien — befüllt bei `finalizeSession`. */
  files: z.record(manifestFileKeySchema, z.string()),
  hash_chain: z.object({
    /** null = noch nicht geprüft (vor finalize). */
    valid: z.boolean().nullable(),
    event_count: z.number().int().nonnegative(),
  }),
});

/** Manifest einer Session (`manifest.json`). */
export type SessionManifest = z.infer<typeof sessionManifestSchema>;

/** Optionen für `SessionStore.openSession`. */
export interface OpenSessionOptions {
  agent: { name: string; version: string; model: string };
  sessionId: string;
  /** Arbeitsverzeichnis der Agent-Session. */
  cwd?: string;
  /** Workspace-Ordner unterhalb des Audit-Roots (Default: "default"). */
  workspace?: string;
  /** Audit-Root (Default: AUDITWALL_HOME bzw. ~/AuditWall). */
  root?: string;
  /** Startzeitpunkt (Default: jetzt). */
  startedAt?: Date;
  redactionMode?: RedactionMode;
  toolVersion?: string;
  repoHash?: string | null;
  hookConfigHash?: string | null;
  buildHash?: string | null;
  /**
   * SBOM-Hash (`sha256:<hex>`) dieses Builds. Fehlt er, wird beim Öffnen über
   * {@link resolveSbomHash} aufgelöst (Pfad-/`AUDITWALL_SBOM_FILE`-basiert),
   * sonst `null`.
   */
  sbomHash?: string | null;
  networkSelftest?: NetworkSelftestResult | null;
}

/** Kurzinfo einer gefundenen Session (für `listSessions`). */
export interface SessionSummary {
  sessionDir: string;
  workspace: string;
  /** Datumsordner (YYYY-MM-DD). */
  date: string;
  /** Ordnername der Session (Timestamp-Agent-Kurz-ID). */
  folderName: string;
  /** Geparstes Manifest oder null, wenn nicht lesbar/ungültig. */
  manifest: SessionManifest | null;
}

/** Geladene Session (für `loadSession`). */
export interface LoadedSession {
  sessionDir: string;
  manifest: SessionManifest;
  events: AuditEvent[];
  /** Lesbare Zeilen aus `policy-decisions.jsonl`, ungeprüft. */
  policyDecisions: unknown[];
}

/** Nur Zeichen, die gefahrlos in Ordnernamen vorkommen dürfen. */
function sanitizeSegment(wert: string, fallback: string): string {
  const bereinigt = wert.replaceAll(/[^A-Za-z0-9._-]+/g, '-').replaceAll(/^[-.]+|[-.]+$/g, '');
  return bereinigt === '' ? fallback : bereinigt;
}

/** Anfang der Session-ID, wie er im Ordnernamen steht. */
function sessionIdSegment(sessionId: string): string {
  return sanitizeSegment(sessionId.slice(0, 8), 'session');
}

/** ISO-Zeitstempel mit Bindestrichen statt Doppelpunkten, z. B. "2026-07-05T14-32-10Z". */
function timestampSegment(datum: Date): string {
  return `${datum.toISOString().slice(0, 19).replaceAll(':', '-')}Z`;
}

/** ISO-8601-UTC mit Millisekunden. */
function isoUtc(datum: Date): string {
  return datum.toISOString();
}

/** Pseudonymisierter Maschinenname: `sha256:` + 16-Hex-Zeichen-Präfix des Hostname-Hashes. */
export function pseudonymizedMachineName(hostname: string = os.hostname()): string {
  const hex = createHash('sha256').update(hostname, 'utf8').digest('hex');
  return `sha256:${hex.slice(0, 16)}`;
}

function sha256File(pfad: string): string {
  return `sha256:${createHash('sha256').update(readFileSync(pfad)).digest('hex')}`;
}

/**
 * Legt eine Datei an (leer), ohne bestehende Inhalte anzutasten
 * (O_APPEND|O_CREAT, mit Symlink-Schutz — siehe fs-guards.ts).
 */
function touchAppendOnly(pfad: string): void {
  appendDateiSicher(pfad, '');
}

/** Name der Sperrdatei für exklusives Anhängen (pro Session-Ordner). */
export const SESSION_LOCK_FILE = '.lock';

/** Wie lange auf die Session-Sperre gewartet wird, bevor abgebrochen wird. */
const LOCK_TIMEOUT_MS = 5000;

/** Ab diesem Alter gilt eine zurückgelassene Sperrdatei als verwaist. */
const LOCK_STALE_MS = 30_000;

/** Synchrones Warten ohne Busy-Loop (Node erlaubt Atomics.wait im Hauptthread). */
function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Erwirbt die exklusive Session-Sperre über eine Sperrdatei (`O_EXCL` via
 * Flag 'wx'). Damit wird „letzten Ketten-Hash lesen + neue Zeile schreiben"
 * prozessübergreifend serialisiert: Parallele Hook-Prozesse (Claude Code führt
 * Tools parallel aus, Subagenten sind eigene Prozesse) können die Kette sonst
 * mit identischem prev_event_hash korrumpieren. Verwaiste Sperren (Prozess
 * abgestürzt) werden nach {@link LOCK_STALE_MS} entfernt.
 *
 * Liefert eine Funktion, die die Sperre wieder freigibt.
 */
function acquireSessionLock(sessionDir: string): () => void {
  const lockPfad = path.join(sessionDir, SESSION_LOCK_FILE);
  const frist = Date.now() + LOCK_TIMEOUT_MS;
  for (;;) {
    // Zustand der Sperrdatei mit lstat prüfen — NIEMALS einem Symlink folgen.
    // Ein an .lock platzierter (Dangling-)Symlink ließ die alte Schleife sonst
    // endlos rotieren (writeFileSync 'wx' → EEXIST, statSync folgt dem toten
    // Link → ENOENT → sofortiger Retry ohne Timeout/Sleep = CPU-DoS + spurloser
    // Audit-Verlust, verify meldete fälschlich GÜLTIG).
    let status;
    try {
      status = lstatSync(lockPfad);
    } catch (fehler) {
      if ((fehler as NodeJS.ErrnoException).code !== 'ENOENT') throw fehler;
      status = undefined; // Pfad frei.
    }

    if (status !== undefined) {
      // Symlink/Sonderdatei an der Lock-Position → Angriff, HART abweisen.
      if (status.isSymbolicLink() || !status.isFile()) {
        throw new Error(
          `Sicherheitsabbruch: Session-Sperre ${lockPfad} ist kein reguläres Sperrfile ` +
            '(Symlink/Sonderdatei). Pfad-Containment: die Sperrdatei muss eine reguläre ' +
            'Datei im Session-Ordner sein.',
        );
      }
      // Verwaiste Sperre (abgestürzter Prozess) entfernen und sofort neu versuchen.
      if (Date.now() - status.mtimeMs > LOCK_STALE_MS) {
        rmSync(lockPfad, { force: true });
        continue;
      }
      // Aktiv gehalten: bis zum Timeout warten (mit Sleep — kein Busy-Loop).
      if (Date.now() > frist) {
        throw new Error(
          `Session-Sperre konnte nicht erworben werden: ${lockPfad} ist seit über ` +
            `${LOCK_TIMEOUT_MS} ms belegt. Hält ein anderer auditwall-Prozess die Session offen?`,
        );
      }
      sleepSync(5 + Math.floor(Math.random() * 15));
      continue;
    }

    // Pfad frei → Sperre exklusiv anlegen (O_CREAT|O_EXCL).
    try {
      writeFileSync(lockPfad, `${process.pid}\n`, { encoding: 'utf8', flag: 'wx' });
      return () => {
        rmSync(lockPfad, { force: true });
      };
    } catch (fehler) {
      if ((fehler as NodeJS.ErrnoException).code !== 'EEXIST') throw fehler;
      // Rennen mit einem anderen Prozess: kurz warten, dann erneut prüfen.
      sleepSync(5 + Math.floor(Math.random() * 15));
    }
  }
}

/**
 * Letzte nicht leere Zeile einer Datei; `null`, wenn sie fehlt oder leer ist. Gelesen
 * wird vom Ende her, damit der Aufwand nicht mit der Länge der Akte wächst.
 */
function letzteZeile(pfad: string): string | null {
  if (!existsSync(pfad)) return null;
  const fd = openSync(pfad, 'r');
  try {
    const groesse = fstatSync(fd).size;
    for (let laenge = 4096; ; laenge *= 8) {
      const puffer = Buffer.alloc(Math.min(laenge, groesse));
      const gelesen = readSync(fd, puffer, 0, puffer.length, groesse - puffer.length);
      // Zeilenumbrüche sind in UTF-8 eindeutig, ein angeschnittenes Zeichen davor stört nicht.
      const text = puffer.toString('utf8', 0, gelesen).trimEnd();
      const umbruch = text.lastIndexOf('\n');
      if (umbruch !== -1 || puffer.length === groesse) {
        return text === '' ? null : text.slice(umbruch + 1);
      }
    }
  } finally {
    closeSync(fd);
  }
}

/** Letzter Hash aus `hash-chain.jsonl` (null = leere Kette). */
function readChainHead(sessionDir: string): string | null {
  const zeile = letzteZeile(path.join(sessionDir, SESSION_FILES.hashChain));
  if (zeile === null) {
    return null;
  }
  let roh: unknown;
  try {
    roh = JSON.parse(zeile);
  } catch {
    throw new Error(
      'Session kann nicht fortgesetzt werden: letzte Zeile von hash-chain.jsonl ist kein gültiges JSON.',
    );
  }
  const eintrag = typeof roh === 'object' && roh !== null ? (roh as Record<string, unknown>) : null;
  const letzterHash = eintrag?.['event_hash'];
  if (typeof letzterHash !== 'string' || !SHA256_HASH_REGEX.test(letzterHash)) {
    throw new Error(
      'Session kann nicht fortgesetzt werden: hash-chain.jsonl enthält keinen gültigen event_hash in der letzten Zeile.',
    );
  }
  return letzterHash;
}

/** Liest `finalized_at` direkt von der Platte (tolerant; null bei Fehlern). */
function readFinalizedAt(sessionDir: string): string | null {
  try {
    const roh: unknown = JSON.parse(
      readFileSync(path.join(sessionDir, SESSION_FILES.manifest), 'utf8'),
    );
    if (typeof roh === 'object' && roh !== null && !Array.isArray(roh)) {
      const wert = (roh as Record<string, unknown>)['finalized_at'];
      return typeof wert === 'string' ? wert : null;
    }
  } catch {
    // tolerant: kaputtes/fehlendes Manifest blockiert das Anhängen nicht.
  }
  return null;
}

function writeManifest(sessionDir: string, manifest: SessionManifest): void {
  writeDateiSicher(
    path.join(sessionDir, SESSION_FILES.manifest),
    `${JSON.stringify(manifest, null, 2)}\n`,
  );
}

function readEventsFile(sessionDir: string): AuditEvent[] {
  const pfad = path.join(sessionDir, SESSION_FILES.events);
  if (!existsSync(pfad)) {
    return [];
  }
  const zeilen = readFileSync(pfad, 'utf8')
    .split('\n')
    .filter((zeile) => zeile.trim() !== '');
  return zeilen.map((zeile, index) => {
    let roh: unknown;
    try {
      roh = JSON.parse(zeile);
    } catch {
      throw new Error(`events.jsonl: Zeile ${index + 1} ist kein gültiges JSON.`);
    }
    return parseEvent(roh);
  });
}

/** Liest `policy-decisions.jsonl`; Fehlendes und Kaputtes wird übergangen. */
function readPolicyDecisions(sessionDir: string): unknown[] {
  let text: string;
  try {
    text = readFileSync(path.join(sessionDir, SESSION_FILES.policyDecisions), 'utf8');
  } catch {
    return [];
  }
  return text.split('\n').flatMap((zeile) => {
    if (zeile.trim() === '') return [];
    try {
      return [JSON.parse(zeile) as unknown];
    } catch {
      return [];
    }
  });
}

/**
 * SessionStore: öffnet einen Session-Ordner, hängt Events append-only an
 * (inklusive Hash-Kette) und finalisiert die Session mit Datei-Hashes im
 * Manifest.
 */
export class SessionStore {
  readonly sessionDir: string;
  readonly sessionId: string;

  private prevEventHash: string;
  private finalized = false;
  private manifest: SessionManifest;

  private constructor(sessionDir: string, sessionId: string, manifest: SessionManifest) {
    this.sessionDir = sessionDir;
    this.sessionId = sessionId;
    this.manifest = manifest;
    this.prevEventHash = genesisHash(sessionId);
  }

  /**
   * Setzt eine bestehende, noch NICHT finalisierte Session fort (z. B. wenn
   * jeder Hook-Aufruf ein eigener CLI-Prozess ist). Die Ketten-Position wird
   * aus der letzten Zeile von `hash-chain.jsonl` wiederhergestellt, sodass
   * neue Events lückenlos an die bestehende Hash-Kette anschließen.
   */
  static resumeSession(sessionDir: string): SessionStore {
    // Pfad-Containment: Die Kettendateien dürfen keine Symlinks sein —
    // sonst würden Events aus dem Audit-Ordner heraus umgelenkt.
    assertRegulaereDatei(path.join(sessionDir, SESSION_FILES.events));
    assertRegulaereDatei(path.join(sessionDir, SESSION_FILES.hashChain));
    const manifest = loadSessionManifest(sessionDir);
    if (manifest.finalized_at !== null) {
      throw new Error(
        'Session ist bereits finalisiert, es können keine weiteren Events angehängt werden.',
      );
    }

    const store = new SessionStore(sessionDir, manifest.session.session_id, manifest);
    store.prevEventHash = readChainHead(sessionDir) ?? store.prevEventHash;
    return store;
  }

  /**
   * Legt die vollständige Ordnerstruktur an und schreibt das
   * initiale Manifest. Existiert der Zielordner bereits, wird ein numerisches
   * Suffix angehängt (keine Session überschreibt eine andere).
   */
  static openSession(options: OpenSessionOptions): SessionStore {
    if (options.sessionId.trim() === '') {
      throw new Error('Session kann nicht geöffnet werden: sessionId darf nicht leer sein.');
    }
    const root = options.root ?? resolveAuditRoot();
    const workspace = sanitizeSegment(options.workspace ?? 'default', 'default');
    const startedAt = options.startedAt ?? new Date();
    const dateSegment = startedAt.toISOString().slice(0, 10);
    const agentSegment = sanitizeSegment(options.agent.name, 'agent');
    const idSegment = sessionIdSegment(options.sessionId);
    const basisName = `${timestampSegment(startedAt)}-${agentSegment}-${idSegment}`;

    const dateDir = path.join(root, workspace, 'sessions', dateSegment);
    let folderName = basisName;
    let suffix = 2;
    while (existsSync(path.join(dateDir, folderName))) {
      folderName = `${basisName}-${suffix}`;
      suffix += 1;
    }
    const sessionDir = path.join(dateDir, folderName);

    ordnerAnlegen(sessionDir);
    for (const unterordner of EVIDENCE_SUBDIRS) {
      ordnerAnlegen(path.join(sessionDir, 'evidence', unterordner));
    }
    ordnerAnlegen(path.join(sessionDir, 'export'));
    touchAppendOnly(path.join(sessionDir, SESSION_FILES.events));
    touchAppendOnly(path.join(sessionDir, SESSION_FILES.hashChain));
    touchAppendOnly(path.join(sessionDir, SESSION_FILES.policyDecisions));
    touchAppendOnly(path.join(sessionDir, SESSION_FILES.redactions));

    const manifest: SessionManifest = {
      schema_version: SCHEMA_VERSION,
      workspace,
      session: {
        session_id: options.sessionId,
        agent: { ...options.agent },
        cwd: options.cwd ?? process.cwd(),
        started_at: isoUtc(startedAt),
        ended_at: null,
      },
      tool_version: options.toolVersion ?? '0.1.0',
      redaction_mode: options.redactionMode ?? DEFAULT_REDACTION_MODE,
      machine_name: pseudonymizedMachineName(),
      user_id: null,
      repo_hash: options.repoHash ?? null,
      hook_config_hash: options.hookConfigHash ?? null,
      build_hash: options.buildHash ?? null,
      sbom_hash: options.sbomHash ?? resolveSbomHash(),
      network_selftest: options.networkSelftest ?? null,
      created_at: isoUtc(new Date()),
      finalized_at: null,
      files: {},
      hash_chain: { valid: null, event_count: 0 },
    };
    writeManifest(sessionDir, manifest);

    const store = new SessionStore(sessionDir, options.sessionId, manifest);
    // Bis zum Abschluss steht hier nur, wo die Ereignisse zu finden sind.
    writeDateiSicher(
      path.join(sessionDir, SESSION_FILES.sessionMd),
      generateOpenSessionMd(manifest),
    );
    return store;
  }

  /**
   * Validiert die Event-Eingabe (ohne `integrity`), berechnet die Hash-Kette
   * und hängt das volle Event append-only an `events.jsonl` sowie den
   * Ketten-Eintrag an `hash-chain.jsonl` an. Liefert das volle Event zurück.
   *
   * Nebenläufigkeit: „Ketten-Kopf lesen + anhängen" läuft unter der exklusiven
   * Session-Sperre (`.lock`, O_EXCL). Vor dem Anhängen wird der Ketten-Kopf
   * gegen die Platte abgeglichen — hat ein paralleler Prozess inzwischen
   * angehängt, wird nahtlos an dessen letzten Hash angeschlossen statt die
   * Kette mit einem doppelten prev_event_hash zu korrumpieren.
   */
  appendEvent(input: AuditEventInput): AuditEvent {
    if (this.finalized) {
      throw new Error(
        'Session ist bereits finalisiert, es können keine weiteren Events angehängt werden.',
      );
    }
    const validiert = parseEventInput(input);
    if (validiert.session.session_id !== this.sessionId) {
      throw new Error(
        `Event gehört nicht zu dieser Session: erwartet session_id "${this.sessionId}", erhalten "${validiert.session.session_id}".`,
      );
    }

    const freigeben = acquireSessionLock(this.sessionDir);
    try {
      // Hat ein anderer Prozess die Session inzwischen finalisiert?
      if (readFinalizedAt(this.sessionDir) !== null) {
        this.finalized = true;
        throw new Error(
          'Session ist bereits finalisiert, es können keine weiteren Events angehängt werden.',
        );
      }

      // Ein anderer Prozess kann inzwischen angehängt haben, deshalb zählt die Platte.
      const prev = readChainHead(this.sessionDir) ?? genesisHash(this.sessionId);
      const hash = computeEventHash(prev, validiert);
      const event: AuditEvent = {
        ...validiert,
        integrity: { prev_event_hash: prev, event_hash: hash },
      };

      // Eine Zeile = ein Event; O_APPEND verhindert Überschreiben, der
      // Symlink-Schutz (fs-guards.ts) verhindert Umlenkung aus dem
      // Audit-Ordner heraus.
      appendDateiSicher(
        path.join(this.sessionDir, SESSION_FILES.events),
        `${JSON.stringify(event)}\n`,
      );
      appendToChain(this.sessionDir, {
        event_id: event.event_id,
        prev_event_hash: prev,
        event_hash: hash,
      });

      this.prevEventHash = hash;
      return event;
    } finally {
      freigeben();
    }
  }

  /**
   * Finalisiert die Session: prüft die Hash-Kette, erzeugt `session.md` neu
   * (Fußzeile mit Kettenstatus), berechnet SHA-256-Hashes aller Session-Dateien
   * und schreibt das aktualisierte Manifest. Danach sind keine weiteren
   * Events mehr erlaubt.
   *
   * Kettenabschluss-Kontrakt: Eine finalisierte Session MUSS mit einem
   * `session.end`-Event enden — `verifyChain` erkennt darüber (zusammen mit
   * `hash_chain.event_count` und den Datei-Hashes im Manifest) eine
   * nachträgliche Suffix-Truncation der beiden JSONL-Dateien.
   */
  finalizeSession(options: { endedAt?: Date } = {}): SessionManifest {
    if (this.finalized) {
      throw new Error('Session ist bereits finalisiert.');
    }
    const endedAt = options.endedAt ?? new Date();
    const freigeben = acquireSessionLock(this.sessionDir);
    try {
      return this.finalizeSessionLocked(endedAt);
    } finally {
      freigeben();
    }
  }

  private finalizeSessionLocked(endedAt: Date): SessionManifest {
    const events = readEventsFile(this.sessionDir);
    const letztes = events[events.length - 1];
    if (letztes === undefined || letztes.event_type !== 'session.end') {
      throw new Error(
        'Session kann nicht finalisiert werden: das letzte Event muss ein session.end-Event sein ' +
          '(Kettenabschluss gegen Suffix-Truncation, siehe docs/HASH-KETTE.md).',
      );
    }
    const kette = verifyChain(this.sessionDir);

    const manifest: SessionManifest = {
      ...this.manifest,
      session: { ...this.manifest.session, ended_at: isoUtc(endedAt) },
      // SBOM-Hash beim Versiegeln (nochmals) auflösen, falls beim Öffnen noch
      // keine SBOM auffindbar war (sekundärer Nachweis).
      sbom_hash: this.manifest.sbom_hash ?? resolveSbomHash(),
      finalized_at: isoUtc(new Date()),
      hash_chain: { valid: kette.valid, event_count: kette.eventCount },
      files: {},
    };

    // session.md VOR dem Datei-Hashing neu erzeugen, damit ihr Hash stimmt.
    writeDateiSicher(
      path.join(this.sessionDir, SESSION_FILES.sessionMd),
      generateSessionMd(events, manifest, { hashChainStatus: kette.valid ? 'gültig' : 'ungültig' }),
    );

    const dateien = [
      SESSION_FILES.events,
      SESSION_FILES.hashChain,
      SESSION_FILES.policyDecisions,
      SESSION_FILES.redactions,
      SESSION_FILES.sessionMd,
    ];
    const files: Record<string, string> = {};
    for (const datei of dateien) {
      files[datei] = sha256File(path.join(this.sessionDir, datei));
    }
    // Belege (evidence/**, OHNE Rohdaten-Tresor) mitverankern: erst dadurch
    // deckt die Signatur über manifest.json die Diffs/Command-Outputs/
    // Redaktionsberichte ab, sodass jede nachträgliche Änderung an einem Beleg
    // bei `verify`/`verify --pack` als Hash-Abweichung auffällt (tamper-evident
    // auch für die forensischen Belege, nicht nur die 5 Top-Level-Dateien).
    for (const beleg of collectEvidenceFiles(this.sessionDir)) {
      files[beleg] = sha256File(path.join(this.sessionDir, ...beleg.split('/')));
    }
    manifest.files = files;

    writeManifest(this.sessionDir, manifest);
    this.manifest = manifest;
    this.finalized = true;
    return manifest;
  }

  /**
   * Erzeugt `session.md` (das menschenlesbare Derivat) für eine noch laufende
   * Session neu, unter derselben Sperre wie {@link appendEvent}. Nur auf
   * Abruf gedacht: Die ganze Akte wird dafür gelesen und geprüft.
   *
   * Warum unter der Sperre: `events.jsonl`/`hash-chain.jsonl` werden append-only
   * geschrieben; ein paralleler Prozess kann mitten in einer (nicht atomaren)
   * Zeile stehen. Läse man Events + `verifyChain` OHNE Sperre, könnte man eine
   * teilgeschriebene letzte Zeile erwischen und fälschlich »Hash-Kette:
   * ungültig« in das Derivat schreiben (irreführender Zwischenstand, der sich
   * beim nächsten Event selbst heilt). Da Schreiber die Sperre halten, sieht
   * dieser Snapshot immer einen konsistenten Zustand.
   *
   * KEINE Wirkung auf die Hash-Kette — `session.md` ist ein Derivat und
   * nicht Teil der Kette.
   */
  updateSessionMdSnapshot(): void {
    if (this.finalized) {
      return;
    }
    const freigeben = acquireSessionLock(this.sessionDir);
    try {
      writeDateiSicher(
        path.join(this.sessionDir, SESSION_FILES.sessionMd),
        renderSessionMd(this.sessionDir),
      );
    } finally {
      freigeben();
    }
  }

  /** Anzahl der bislang angehängten Events, auch der von anderen Prozessen. */
  get appendedEventCount(): number {
    return readFileSync(path.join(this.sessionDir, SESSION_FILES.hashChain), 'utf8')
      .split('\n')
      .filter((zeile) => zeile.trim() !== '').length;
  }

  /** Aktueller Ketten-Hash (event_hash des letzten Events bzw. Genesis-Hash). */
  get lastEventHash(): string {
    return this.prevEventHash;
  }
}

function tryLoadManifest(sessionDir: string): SessionManifest | null {
  const pfad = path.join(sessionDir, SESSION_FILES.manifest);
  if (!existsSync(pfad)) {
    return null;
  }
  try {
    const roh: unknown = JSON.parse(readFileSync(pfad, 'utf8'));
    const ergebnis = sessionManifestSchema.safeParse(roh);
    return ergebnis.success ? ergebnis.data : null;
  } catch {
    return null;
  }
}

function listDirectories(pfad: string): string[] {
  if (!existsSync(pfad)) {
    return [];
  }
  return readdirSync(pfad, { withFileTypes: true })
    .filter((eintrag) => eintrag.isDirectory())
    .map((eintrag) => eintrag.name)
    .sort();
}

/**
 * Listet alle Sessions unterhalb des Audit-Roots
 * (`<root>/<workspace>/sessions/<datum>/<session>`), sortiert nach Pfad.
 * Der Konfigurationsordner `.auditwall` wird übersprungen.
 */
export function listSessions(root: string = resolveAuditRoot()): SessionSummary[] {
  return sammleSessions(root, () => true);
}

/**
 * Alle Akten zu einer Session-ID, die älteste zuerst, gleich in welchem Workspace.
 * Der Ordnername enthält den Anfang der ID; nur passende Manifeste werden gelesen,
 * denn jeder Hook-Aufruf sucht seine Akte auf diesem Weg.
 */
export function listSessionsById(root: string, sessionId: string): SessionSummary[] {
  const ende = `-${sessionIdSegment(sessionId)}`;
  // Bei gleichem Namen hängt openSession eine laufende Nummer an.
  const passt = (ordner: string): boolean =>
    ordner.endsWith(ende) || ordner.replace(/-\d+$/, '').endsWith(ende);
  return sammleSessions(root, passt)
    .filter((session) => session.manifest?.session.session_id === sessionId)
    .sort((a, b) => {
      const [x, y] = [a, b].map((s) => `${s.manifest?.created_at ?? ''} ${s.folderName}`) as [
        string,
        string,
      ];
      return x < y ? -1 : x > y ? 1 : 0;
    });
}

/** Hash des letzten Ereignisses einer Akte; `null`, wenn es keinen lesbaren gibt. */
export function readLastEventHash(sessionDir: string): string | null {
  try {
    return readChainHead(sessionDir);
  } catch {
    return null;
  }
}

/**
 * Führt `anlegen` aus, während kein anderer Prozess eine Akte anlegt. Agenten rufen
 * mehrere Hooks gleichzeitig auf; ohne diese Sperre entstünden zu einer Sitzung, die
 * noch keine Akte hat, zwei.
 */
export function withOpenLock<T>(root: string, anlegen: () => T): T {
  const ordner = path.join(root, CONFIG_DIR_NAME);
  ordnerAnlegen(ordner);
  const freigeben = acquireSessionLock(ordner);
  try {
    return anlegen();
  } finally {
    freigeben();
  }
}

function sammleSessions(root: string, passt: (ordner: string) => boolean): SessionSummary[] {
  const ergebnis: SessionSummary[] = [];
  for (const workspace of listDirectories(root)) {
    if (workspace === CONFIG_DIR_NAME) {
      continue;
    }
    const sessionsDir = path.join(root, workspace, 'sessions');
    for (const datum of listDirectories(sessionsDir)) {
      const datumDir = path.join(sessionsDir, datum);
      for (const folderName of listDirectories(datumDir)) {
        if (!passt(folderName)) continue;
        const sessionDir = path.join(datumDir, folderName);
        ergebnis.push({
          sessionDir,
          workspace,
          date: datum,
          folderName,
          manifest: tryLoadManifest(sessionDir),
        });
      }
    }
  }
  return ergebnis;
}

/**
 * Lädt und validiert das `manifest.json` einer Session.
 * Wirft bei fehlender/ungültiger Datei einen deutschen Fehler.
 */
export function loadSessionManifest(sessionDir: string): SessionManifest {
  const manifestPfad = path.join(sessionDir, SESSION_FILES.manifest);
  if (!existsSync(manifestPfad)) {
    throw new Error(`Session kann nicht geladen werden: ${manifestPfad} fehlt.`);
  }
  let roh: unknown;
  try {
    roh = JSON.parse(readFileSync(manifestPfad, 'utf8'));
  } catch (fehler) {
    throw new Error(
      `Session kann nicht geladen werden: manifest.json ist kein gültiges JSON (${String(fehler)}).`,
    );
  }
  const geparst = sessionManifestSchema.safeParse(roh);
  if (!geparst.success) {
    const details = geparst.error.issues
      .map((issue) => `${issue.path.join('.') || '(Wurzel)'}: ${issue.message}`)
      .join('; ');
    throw new Error(`Session kann nicht geladen werden, manifest.json ist ungültig: ${details}`);
  }
  return geparst.data;
}

/**
 * Inhalt von `session.md` nach dem jetzigen Stand der Akte. Für laufende Sitzungen
 * steht auf der Platte bis zum Abschluss nur ein Hinweis, Pakete brauchen aber die
 * vollständige Timeline.
 */
export function renderSessionMd(sessionDir: string): string {
  return generateSessionMd(readEventsFile(sessionDir), loadSessionManifest(sessionDir), {
    hashChainStatus: verifyChain(sessionDir).valid ? 'gültig' : 'ungültig',
  });
}

/**
 * Lädt eine Session vollständig: validiertes Manifest + alle Events aus
 * `events.jsonl`. Wirft bei fehlenden/ungültigen Dateien deutsche Fehler.
 */
export function loadSession(sessionDir: string): LoadedSession {
  return {
    sessionDir,
    manifest: loadSessionManifest(sessionDir),
    events: readEventsFile(sessionDir),
    policyDecisions: readPolicyDecisions(sessionDir),
  };
}
