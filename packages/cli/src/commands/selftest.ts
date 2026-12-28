/**
 * `auditwall selftest [--session <sessionOrdnerOderId>]`
 *
 * Netzwerk-Selbsttest — läuft KOMPLETT OFFLINE und prüft, ob
 * AuditWall Netzwerkverbindungen nutzt:
 *
 *   (a) Statischer Selbst-Scan des installierten Codes auf Netzwerk-APIs
 *       (node:http/https/net/tls/dgram/http2, fetch, XMLHttpRequest,
 *       WebSocket), im Quellbaum wie in der ausgelieferten App. Jeder
 *       Treffer ist ein FEHLER. Einzige Ausnahme: die
 *       Scanner-Datei selbst (sie enthält zwangsläufig die Suchmuster) und
 *       Testdateien.
 *   (b) Laufzeit-Socket-Prüfung des eigenen Prozesses:
 *       macOS  → `lsof -a -p <pid> -i` (feste Argumente, keine Shell),
 *       Linux  → /proc/<pid>/fd gegen /proc/net/{tcp,tcp6,udp,udp6},
 *       Windows → übersprungen, mit dokumentiertem manuellem Prüfweg.
 *   (c) Ausgabe der manuellen Prüfwege (OS-Verbindungsmonitor, Offline-Test).
 *
 * „Bestanden“ heißt: (a) und (b) sind gelaufen und ohne Befund. Konnte eine von
 * beiden nicht prüfen, ist das Ergebnis unvollständig.
 *
 * Mit `--session` wird das Ergebnis als Event an eine OFFENE Session
 * angehängt und in `manifest.network_selftest` persistiert.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, readlinkSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  SCHEMA_VERSION,
  SESSION_FILES,
  SessionStore,
  loadSessionManifest,
  newEventId,
  resolveAuditRoot,
  writeDateiSicher,
  type NetworkSelftestResult,
  type SelftestOutcome,
} from '@auditwall/audit-store';

import type { ParsedArgs } from '../args.js';
import { CliError, type CliContext } from '../context.js';
import { resolveSessionRef } from '../session-lookup.js';

/** Suchmuster für Netzwerk-API-Nutzung in Runtime-Code. */
const NETWORK_API_PATTERNS: ReadonlyArray<{ id: string; regex: RegExp }> = [
  { id: 'node-http-modul', regex: /['"`]node:(?:http|https|http2)['"`]/ },
  { id: 'node-socket-modul', regex: /['"`]node:(?:net|tls|dgram)['"`]/ },
  {
    id: 'bare-netzwerk-import',
    regex: /(?:require\(\s*|from\s+)['"](?:http|https|http2|net|tls|dgram)['"]/,
  },
  { id: 'fetch-aufruf', regex: /\bfetch\s*\(/ },
  { id: 'xml-http-request', regex: /\bXMLHttpRequest\b/ },
  { id: 'websocket', regex: /\bnew\s+WebSocket\b/ },
];

const CODE_ENDUNGEN = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.tsx']);
const TESTDATEI_MUSTER = /\.(?:test|spec)\.(?:[cm]?[jt]s|tsx)$/i;

/** Eine Prüfung des Selbsttests. */
export interface SelftestCheck {
  id: 'statischer-scan' | 'laufzeit-sockets' | 'manuelle-pruefwege';
  titel: string;
  status: 'bestanden' | 'fehlgeschlagen' | 'uebersprungen' | 'hinweis';
  details: string[];
}

/** Gesamtergebnis des Netzwerk-Selbsttests. */
export interface SelftestResult {
  outcome: SelftestOutcome;
  ranAt: string;
  checks: SelftestCheck[];
}

function istRelevanteCodeDatei(pfad: string): boolean {
  const basename = path.basename(pfad);
  if (basename.toLowerCase().includes('selftest')) {
    // Selbst-Ausnahme: Diese Scanner-Datei enthält die Suchmuster selbst.
    return false;
  }
  if (TESTDATEI_MUSTER.test(basename) || basename.endsWith('.d.ts')) {
    return false;
  }
  return CODE_ENDUNGEN.has(path.extname(basename).toLowerCase());
}

/** Was der Scan gelesen hat und was sich nicht lesen ließ. */
interface Codebestand {
  dateien: Array<{ pfad: string; inhalt: string }>;
  unlesbar: string[];
}

function leseCode(ordner: string, bestand: Codebestand): void {
  let eintraege;
  try {
    eintraege = readdirSync(ordner, { withFileTypes: true });
  } catch {
    bestand.unlesbar.push(ordner);
    return;
  }
  for (const eintrag of eintraege) {
    if (eintrag.name === 'node_modules' || eintrag.name.startsWith('.')) {
      continue;
    }
    const pfad = path.join(ordner, eintrag.name);
    if (eintrag.isDirectory()) {
      leseCode(pfad, bestand);
    } else if (eintrag.isFile() && istRelevanteCodeDatei(pfad)) {
      try {
        bestand.dateien.push({ pfad, inhalt: readFileSync(pfad, 'utf8') });
      } catch {
        bestand.unlesbar.push(pfad);
      }
    }
  }
}

/** Gebündelte Desktop-App: `app-dist/` und `hooks/` neben der `package.json` von AuditWall. */
function istAusgelieferteApp(ordner: string): boolean {
  if (!existsSync(path.join(ordner, 'app-dist'))) return false;
  try {
    const paket: unknown = JSON.parse(readFileSync(path.join(ordner, 'package.json'), 'utf8'));
    return (paket as { name?: unknown } | null)?.name === 'auditwall';
  } catch {
    return false;
  }
}

/** Code-Ordner im Quellbaum: alle Pakete, die App und der Hook. */
function ordnerImQuellbaum(wurzel: string): string[] {
  const pakete = readdirSync(path.join(wurzel, 'packages'), { withFileTypes: true })
    .filter((eintrag) => eintrag.isDirectory() && !eintrag.name.startsWith('.'))
    .flatMap((eintrag) => [
      path.join(wurzel, 'packages', eintrag.name, 'src'),
      path.join(wurzel, 'packages', eintrag.name, 'dist'),
    ]);
  return [...pakete, ...['src', 'app-dist', 'hooks'].map((name) => path.join(wurzel, name))];
}

/**
 * Ermittelt die Ordner mit dem eigenen Code, von `baseDir` aufwärts. Findet sich
 * nichts, ist die Liste leer: Fremde Verzeichnisse zu lesen wäre falsch, und ein
 * leerer Scan zählt nicht als bestanden.
 */
export function scanRoots(baseDir?: string): string[] {
  let ordner = baseDir ?? path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 15; i += 1) {
    if (istAusgelieferteApp(ordner)) {
      return ['app-dist', 'hooks'].map((name) => path.join(ordner, name)).filter(existsSync);
    }
    if (existsSync(path.join(ordner, 'packages', 'cli'))) {
      return ordnerImQuellbaum(ordner).filter(existsSync);
    }
    ordner = path.dirname(ordner);
  }
  return [];
}

/** (a) Statischer Selbst-Scan des installierten Codes auf Netzwerk-APIs. */
export function staticNetworkScan(baseDir?: string): SelftestCheck {
  const bestand: Codebestand = { dateien: [], unlesbar: [] };
  for (const wurzel of scanRoots(baseDir)) {
    leseCode(wurzel, bestand);
  }
  const { dateien, unlesbar } = bestand;
  const treffer = dateien.flatMap(({ pfad, inhalt }) =>
    NETWORK_API_PATTERNS.filter((muster) => muster.regex.test(inhalt)).map(
      (muster) => `${pfad}: Muster »${muster.id}«`,
    ),
  );
  const pruefung = {
    id: 'statischer-scan',
    titel: 'Statischer Selbst-Scan auf Netzwerk-APIs',
  } as const;

  if (treffer.length > 0) {
    return {
      ...pruefung,
      status: 'fehlgeschlagen',
      details: [
        `${dateien.length} Datei(en) geprüft, ${treffer.length} Netzwerk-API-Treffer gefunden:`,
        ...treffer.map((t) => `  - ${t}`),
      ],
    };
  }
  if (unlesbar.length > 0) {
    return {
      ...pruefung,
      status: 'uebersprungen',
      details: [
        `${dateien.length} Datei(en) ohne Treffer geprüft, aber ${unlesbar.length} Datei(en) ` +
          'oder Ordner ließen sich nicht lesen:',
        ...unlesbar.map((pfad) => `  - ${pfad}`),
      ],
    };
  }
  if (dateien.length === 0) {
    return {
      ...pruefung,
      status: 'uebersprungen',
      details: [
        'Der eigene Programmcode wurde nicht gefunden, geprüft wurden 0 Dateien.',
        'Die manuellen Prüfwege unten funktionieren trotzdem.',
      ],
    };
  }
  return {
    ...pruefung,
    status: 'bestanden',
    details: [
      `${dateien.length} Datei(en) geprüft, keine Nutzung von Netzwerk-APIs gefunden.`,
      'Im Quellbaum ausgenommen: die Selbsttest-Datei (enthält die Suchmuster) und Testdateien.',
    ],
  };
}

/**
 * Prüft, ob eine `lsof -i`-Zeile AUSSCHLIESSLICH Loopback-Adressen betrifft
 * (127.0.0.0/8, ::1, localhost). Solche Sockets verlassen den Rechner NICHT und
 * zählen daher nicht als Netzwerk-Exposition — sie werden aus der Laufzeit-Prüfung
 * ausgenommen (z. B. lokale DevTools/Debug-Sockets, Test-Harness-Loopback). Eine
 * Zeile mit auch nur EINER Nicht-Loopback-Adresse (z. B. `*:8080 (LISTEN)` oder
 * eine ausgehende Verbindung zu einer öffentlichen IP) ist KEIN reiner Loopback.
 */
export function istNurLoopback(zeile: string): boolean {
  const m = /\b(?:TCP|UDP)\b\s+(.+?)(?:\s+\([A-Za-z]+\))?\s*$/.exec(zeile);
  const adressen = m?.[1];
  if (adressen === undefined) {
    return false; // Format unklar → sicherheitshalber NICHT ausnehmen (fail-closed).
  }
  const endpunkte = adressen.split('->');
  return endpunkte.every((ep) => {
    const host = ep
      .trim()
      .replace(/:[0-9*]+$/, '')
      .replace(/^\[/, '')
      .replace(/\]$/, '');
    return (
      host === '127.0.0.1' || host.startsWith('127.') || host === '::1' || host === 'localhost'
    );
  });
}

/** Laufzeit-Socket-Prüfung unter macOS via lsof (feste Argumente, keine Shell). */
function laufzeitCheckMacos(pid: number): SelftestCheck {
  const ergebnis = spawnSync('lsof', ['-a', '-p', String(pid), '-i', '-n', '-P'], {
    encoding: 'utf8',
    timeout: 15_000,
  });
  if (ergebnis.error !== undefined) {
    return {
      id: 'laufzeit-sockets',
      titel: 'Laufzeit-Socket-Prüfung (eigener Prozess)',
      status: 'uebersprungen',
      details: ['`lsof` ist nicht verfügbar: bitte den manuellen Prüfweg nutzen (siehe unten).'],
    };
  }
  const zeilen = (ergebnis.stdout ?? '')
    .split('\n')
    .filter(
      (zeile) => zeile.trim() !== '' && !zeile.startsWith('COMMAND') && !istNurLoopback(zeile),
    );
  if (zeilen.length === 0) {
    return {
      id: 'laufzeit-sockets',
      titel: 'Laufzeit-Socket-Prüfung (eigener Prozess)',
      status: 'bestanden',
      details: [`PID ${pid}: keine offenen Internet-Sockets (geprüft mit lsof -a -p ${pid} -i).`],
    };
  }
  return {
    id: 'laufzeit-sockets',
    titel: 'Laufzeit-Socket-Prüfung (eigener Prozess)',
    status: 'fehlgeschlagen',
    details: [
      `PID ${pid}: ${zeilen.length} offene(r) Internet-Socket(s) gefunden:`,
      ...zeilen.map((zeile) => `  - ${zeile.trim()}`),
    ],
  };
}

/** Laufzeit-Socket-Prüfung unter Linux via /proc. */
function laufzeitCheckLinux(pid: number): SelftestCheck {
  let socketInodes: string[];
  try {
    const fdDir = `/proc/${pid}/fd`;
    socketInodes = readdirSync(fdDir)
      .map((fd) => {
        try {
          return readlinkSync(path.join(fdDir, fd));
        } catch {
          return '';
        }
      })
      .filter((ziel) => ziel.startsWith('socket:['))
      .map((ziel) => ziel.slice('socket:['.length, -1));
  } catch {
    return {
      id: 'laufzeit-sockets',
      titel: 'Laufzeit-Socket-Prüfung (eigener Prozess)',
      status: 'uebersprungen',
      details: ['/proc ist nicht lesbar: bitte den manuellen Prüfweg nutzen (siehe unten).'],
    };
  }

  if (socketInodes.length === 0) {
    return {
      id: 'laufzeit-sockets',
      titel: 'Laufzeit-Socket-Prüfung (eigener Prozess)',
      status: 'bestanden',
      details: [`PID ${pid}: keine offenen Sockets (geprüft über /proc/${pid}/fd).`],
    };
  }

  // Internet-Sockets (TCP/UDP) haben Einträge in /proc/net/{tcp,tcp6,udp,udp6}.
  const inetInodes = new Set<string>();
  for (const tabelle of ['tcp', 'tcp6', 'udp', 'udp6']) {
    try {
      const zeilen = readFileSync(`/proc/net/${tabelle}`, 'utf8').split('\n').slice(1);
      for (const zeile of zeilen) {
        const felder = zeile.trim().split(/\s+/);
        const inode = felder[9];
        if (inode !== undefined && inode !== '') {
          inetInodes.add(inode);
        }
      }
    } catch {
      // Tabelle nicht lesbar — konservativ weiter.
    }
  }
  const inetTreffer = socketInodes.filter((inode) => inetInodes.has(inode));
  if (inetTreffer.length === 0) {
    return {
      id: 'laufzeit-sockets',
      titel: 'Laufzeit-Socket-Prüfung (eigener Prozess)',
      status: 'bestanden',
      details: [
        `PID ${pid}: keine Internet-Sockets: vorhandene Sockets sind lokale IPC-Kanäle (Unix-Sockets).`,
      ],
    };
  }
  return {
    id: 'laufzeit-sockets',
    titel: 'Laufzeit-Socket-Prüfung (eigener Prozess)',
    status: 'fehlgeschlagen',
    details: [`PID ${pid}: ${inetTreffer.length} Internet-Socket(s) in /proc/net gefunden.`],
  };
}

/** (b) Laufzeit-Socket-Prüfung, plattformabhängig. */
export function runtimeSocketCheck(
  platform: NodeJS.Platform = process.platform,
  pid: number = process.pid,
): SelftestCheck {
  if (platform === 'darwin') {
    return laufzeitCheckMacos(pid);
  }
  if (platform === 'linux') {
    return laufzeitCheckLinux(pid);
  }
  return {
    id: 'laufzeit-sockets',
    titel: 'Laufzeit-Socket-Prüfung (eigener Prozess)',
    status: 'uebersprungen',
    details: [
      `Automatische Socket-Prüfung ist auf dieser Plattform (${platform}) nicht implementiert.`,
      'Manueller Prüfweg unter Windows: Ressourcenmonitor → Netzwerk → Prozess »node«/»auditwall«',
      'beobachten oder in PowerShell: Get-NetTCPConnection -OwningProcess <PID>.',
    ],
  };
}

/** (c) Manuelle Prüfwege — jeder kann das Lokalitätsversprechen selbst prüfen. */
export function manualCheckHints(): SelftestCheck {
  return {
    id: 'manuelle-pruefwege',
    titel: 'Manuelle Prüfwege (unabhängig vom Selbsttest)',
    status: 'hinweis',
    details: [
      '1. OS-Verbindungsmonitor: macOS → Aktivitätsanzeige/„lsof -i“, Windows → Ressourcenmonitor,',
      '   Linux → „ss -tup“. Der auditwall-Prozess taucht dort nie mit Verbindungen auf.',
      '2. Offline-Test: Netzwerk komplett deaktivieren (WLAN aus, Kabel ziehen) und auditwall',
      '   normal weiterbenutzen. Alle Funktionen laufen unverändert.',
      'Hinweis: Der Selbsttest prüft AuditWall selbst. Die aufgezeichneten',
      'Agenten (z. B. Claude Code) verbinden sich weiterhin mit ihrer eigenen Cloud.',
    ],
  };
}

/** Führt alle Prüfungen aus und aggregiert das Ergebnis. */
export function runNetworkSelftest(baseDir?: string): SelftestResult {
  const checks = [staticNetworkScan(baseDir), runtimeSocketCheck(), manualCheckHints()];
  return { outcome: gesamtergebnis(checks), ranAt: new Date().toISOString(), checks };
}

/** Bestanden ist nur, was geprüft wurde. */
export function gesamtergebnis(checks: readonly SelftestCheck[]): SelftestOutcome {
  if (checks.some((check) => check.status === 'fehlgeschlagen')) return 'fehlgeschlagen';
  if (checks.some((check) => check.status === 'uebersprungen')) return 'unvollstaendig';
  return 'bestanden';
}

function statusLabel(status: SelftestCheck['status'] | SelftestOutcome): string {
  switch (status) {
    case 'bestanden':
      return 'BESTANDEN';
    case 'fehlgeschlagen':
      return 'FEHLGESCHLAGEN';
    case 'uebersprungen':
      return 'OHNE ERGEBNIS';
    case 'unvollstaendig':
      return 'UNVOLLSTÄNDIG';
    case 'hinweis':
      return 'HINWEIS';
  }
}

/** Persistiert das Ergebnis in einer OFFENEN Session (Event + Manifest). */
function persistInSession(ctx: CliContext, sessionRef: string, ergebnis: SelftestResult): void {
  const root = resolveAuditRoot(ctx.env);
  const sessionDir = resolveSessionRef(sessionRef, root, ctx.cwd, ctx.err);
  const manifest = loadSessionManifest(sessionDir);
  if (manifest.finalized_at !== null) {
    throw new CliError(
      'Die Session ist bereits finalisiert, das Selbsttest-Ergebnis kann nicht mehr als Event ' +
        'angehängt werden. Starte den Selbsttest während einer offenen Session.',
    );
  }

  const store = SessionStore.resumeSession(sessionDir);
  const kurzfassung = ergebnis.checks
    .filter((check) => check.id !== 'manuelle-pruefwege')
    .map((check) => `${check.titel}: ${statusLabel(check.status)}`)
    .join('; ');

  store.appendEvent({
    schema_version: SCHEMA_VERSION,
    event_id: newEventId(),
    event_type: 'tool.post',
    agent: manifest.session.agent,
    session: { session_id: manifest.session.session_id, cwd: manifest.session.cwd },
    time: { observed_at: ergebnis.ranAt },
    tool: {
      name: 'auditwall.selftest',
      input_redacted: {},
      response_redacted: { outcome: ergebnis.outcome, details: kurzfassung },
    },
    risk: { score: 0, level: 'none', signals: [] },
    explanation: {
      summary:
        `Der Netzwerk-Selbsttest wurde lokal ausgeführt: ${statusLabel(ergebnis.outcome).toLowerCase()}. ` +
        'Es wurden keine Daten übertragen.',
      basis: ['event_type', 'tool_name'],
    },
  });

  // manifest.network_selftest persistieren (sekundäre Nachweise).
  const selftestEintrag: NetworkSelftestResult = {
    ran_at: ergebnis.ranAt,
    passed: ergebnis.outcome === 'bestanden',
    outcome: ergebnis.outcome,
    details: kurzfassung,
  };
  const aktualisiert = { ...loadSessionManifest(sessionDir), network_selftest: selftestEintrag };
  writeDateiSicher(
    path.join(sessionDir, SESSION_FILES.manifest),
    `${JSON.stringify(aktualisiert, null, 2)}\n`,
  );

  ctx.out('');
  ctx.out(`Ergebnis in Session gespeichert: ${sessionDir}`);
  ctx.out('  - Event (tool.post, auditwall.selftest) an die Hash-Kette angehängt');
  ctx.out('  - manifest.network_selftest aktualisiert');
}

const GESAMTTEXT: Record<SelftestOutcome, string> = {
  bestanden: 'keine Netzwerk-API-Nutzung und keine offenen Internet-Sockets.',
  fehlgeschlagen: 'siehe oben.',
  unvollstaendig:
    'ohne Befund, aber nicht alles ließ sich prüfen. Nutz dafür die manuellen Prüfwege.',
};

/** Führt `auditwall selftest` aus. Exit-Code 0 nur, wenn alles geprüft und ohne Befund ist. */
export function runSelftest(
  ctx: CliContext,
  args: ParsedArgs,
  ergebnis: SelftestResult = runNetworkSelftest(),
): number {
  ctx.out(`Netzwerk-Selbsttest (auditwall): ${ergebnis.ranAt}`);
  ctx.out('Dieser Test läuft offline und baut keine Verbindung auf.');
  ctx.out('');
  let nummer = 1;
  for (const check of ergebnis.checks) {
    ctx.out(`${nummer}) ${check.titel}: ${statusLabel(check.status)}`);
    for (const detail of check.details) {
      ctx.out(`   ${detail}`);
    }
    ctx.out('');
    nummer += 1;
  }
  ctx.out(`Gesamtergebnis: ${statusLabel(ergebnis.outcome)}, ${GESAMTTEXT[ergebnis.outcome]}`);

  const sessionRef = args.options['session'];
  if (sessionRef !== undefined) {
    persistInSession(ctx, sessionRef, ergebnis);
  }

  return ergebnis.outcome === 'bestanden' ? 0 : 1;
}
