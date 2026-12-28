#!/usr/bin/env node
/**
 * AuditWall — Netzwerk-Isolationstest
 * ============================================================
 *
 * Beweist IN-PROCESS und DETERMINISTISCH, dass der komplette Kern-Workflow von
 * AuditWall OHNE JEDEN Netzwerkzugriff durchläuft.
 *
 * Vorgehen:
 *   1. ALLE Netz-Module werden im laufenden Prozess „vergiftet": jeder
 *      Verbindungs-, Lausch- oder Namensauflösungsversuch wirft sofort einen
 *      markierten Fehler und wird MIT Aufrufstelle gezählt. Betroffen sind
 *      node:net, node:tls, node:http, node:https, node:dgram, node:dns
 *      (inkl. lookup/resolve*), node:dns/promises sowie das globale fetch/undici
 *      (und WebSocket, falls vorhanden).
 *   2. Danach läuft der VOLLSTÄNDIGE Workflow rein lokal in einem frischen
 *      temporären AUDITWALL_HOME:
 *        ingest (session.start → tool → prompt → assistant → session.end/finalize)
 *        → report (session.md neu) → verify → Audit-Pack export → readiness.
 *      Getrieben wird der ECHTE CLI-Kern (`runCli` aus dem gebauten Paket) —
 *      also exakt der Produktcode, nicht eine Attrappe.
 *   3. ASSERTION: Jeder Schritt liefert Exit 0 UND es gab NULL
 *      Verbindungsversuche. Jeder Versuch ⇒ Fehlschlag mit Aufrufstelle.
 *
 * WICHTIG: Dieser Test patcht die Netz-Module IN-PROCESS und
 * macht KEINE echten Verbindungen. Er beweist, dass DIESER Workflow im
 * Produktcode keinen Socket öffnet und keine Auflösung anstößt — er ersetzt
 * NICHT den Laufzeit-Kein-Port-Nachweis der Electron-App
 * (scripts/app-runtime-noport.mjs) und kann Umgehungen außerhalb des Node-
 * Prozesses (z. B. vom Agenten selbst gestartete Subprozesse) nicht abdecken.
 *
 * Läuft headless und ohne Netz. Exit-Codes: 0 = sauber, 1 = Verstoß/Fehler.
 * Mit `--json` wird am Ende eine maschinenlesbare Zusammenfassung ausgegeben.
 */

import net from 'node:net';
import tls from 'node:tls';
import http from 'node:http';
import https from 'node:https';
import dgram from 'node:dgram';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

import { runCli } from 'auditwall';

const PRAEFIX = '[network-isolation]';
const jsonModus = process.argv.includes('--json');

function log(msg) {
  if (!jsonModus) {
    process.stdout.write(`${PRAEFIX} ${msg}\n`);
  }
}

/** Gesammelte Verbindungsversuche (jeder ist ein Verstoß). */
const versuche = [];

/** Erste, relevante Aufrufstelle aus dem Stack (ohne diese Trap-Datei). */
function aufrufstelle() {
  const stack = new Error().stack ?? '';
  const zeilen = stack.split('\n').slice(1);
  for (const zeile of zeilen) {
    if (!zeile.includes('network-isolation-test.mjs') && zeile.trim().startsWith('at ')) {
      return zeile.trim();
    }
  }
  return zeilen[0]?.trim() ?? '(unbekannt)';
}

/** Erzeugt eine Trap-Funktion, die zählt und mit Aufrufstelle wirft. */
function trap(api) {
  return function blockiert(...args) {
    const stelle = aufrufstelle();
    versuche.push({ api, stelle, arg: kurzArg(args) });
    throw new Error(
      `AUDITWALL_NETWORK_BLOCKED: »${api}« wurde aufgerufen (Aufrufstelle: ${stelle}). ` +
        'Der Produktcode darf keinerlei Netzwerkzugriff anstoßen.',
    );
  };
}

/** Kürzt das erste Argument für die Diagnose (kein volles Objekt-Dump). */
function kurzArg(args) {
  const a = args[0];
  if (a == null) return '';
  if (typeof a === 'string') return a.slice(0, 80);
  if (typeof a === 'number') return String(a);
  if (typeof a === 'object') {
    const host = a.host ?? a.hostname ?? a.address;
    const port = a.port;
    return [host, port]
      .filter((x) => x != null)
      .join(':')
      .slice(0, 80);
  }
  return '';
}

/** Ersetzt jede Funktions-Eigenschaft eines Moduls durch eine Trap. */
function vergifteFunktionen(modul, name, ausser = new Set()) {
  for (const key of Object.keys(modul)) {
    if (ausser.has(key)) continue;
    if (typeof modul[key] === 'function') {
      try {
        modul[key] = trap(`${name}.${key}`);
      } catch {
        // Nicht überschreibbare (getter-basierte) Exporte überspringen.
      }
    }
  }
}

/** Installiert alle Netz-Traps im laufenden Prozess. */
function installiereTraps() {
  // node:net — Verbindungsaufbau UND Lauschen (Port öffnen) verbieten.
  net.connect = trap('net.connect');
  net.createConnection = trap('net.createConnection');
  net.Socket.prototype.connect = trap('net.Socket.prototype.connect');
  net.Server.prototype.listen = trap('net.Server.prototype.listen');

  // node:tls — verschlüsselte Verbindungen verbieten.
  tls.connect = trap('tls.connect');
  if (tls.TLSSocket?.prototype) {
    tls.TLSSocket.prototype.connect = trap('tls.TLSSocket.prototype.connect');
  }

  // node:http / node:https — Requests und Server-Listen verbieten.
  for (const [modul, name] of [
    [http, 'http'],
    [https, 'https'],
  ]) {
    modul.request = trap(`${name}.request`);
    modul.get = trap(`${name}.get`);
    if (modul.Server?.prototype) {
      modul.Server.prototype.listen = trap(`${name}.Server.prototype.listen`);
    }
  }

  // node:dgram — UDP: bind/connect/send der erzeugten Sockets verbieten.
  const echterCreate = dgram.createSocket.bind(dgram);
  dgram.createSocket = function createSocketTrap(...args) {
    // Socket-Objekt erzeugen, aber jede netzwerkwirksame Methode vergiften.
    let sock;
    try {
      sock = echterCreate(...args);
    } catch {
      // Falls schon das Erzeugen scheitert, als Versuch zählen.
      return trap('dgram.createSocket')(...args);
    }
    for (const m of ['bind', 'connect', 'send']) {
      if (typeof sock[m] === 'function') {
        sock[m] = trap(`dgram.Socket.${m}`);
      }
    }
    return sock;
  };

  // node:dns (+ /promises) — jede Namensauflösung verbieten (lookup/resolve*).
  vergifteFunktionen(dns, 'dns', new Set(['setServers', 'getServers', 'setDefaultResultOrder']));
  vergifteFunktionen(
    dnsPromises,
    'dns/promises',
    new Set(['setServers', 'getServers', 'setDefaultResultOrder']),
  );

  // Globales fetch/undici + WebSocket.
  globalThis.fetch = trap('globalThis.fetch');
  if (typeof globalThis.WebSocket === 'function') {
    globalThis.WebSocket = trap('globalThis.WebSocket');
  }
}

/** Ein normalisiertes Roh-Event für `auditwall ingest`. */
function ereignis(obj) {
  return JSON.stringify(obj);
}

async function main() {
  installiereTraps();
  log('Netz-Module vergiftet (net/tls/http/https/dgram/dns/dns.promises/fetch).');

  const home = mkdtempSync(path.join(os.tmpdir(), 'auditwall-netiso-'));
  const cwd = mkdtempSync(path.join(os.tmpdir(), 'auditwall-netiso-cwd-'));
  const sessionId = 'netiso-session-0001';
  const env = { ...process.env, AUDITWALL_HOME: home };
  // AUDITWALL_SBOM_FILE NICHT setzen — der Workflow soll auch ohne SBOM
  // laufen; der SBOM-Nachweis wird separat getestet.
  delete env.AUDITWALL_SBOM_FILE;

  const ausgaben = [];
  const schritte = [];

  /** Führt einen CLI-Aufruf rein lokal aus und protokolliert das Ergebnis. */
  async function run(name, argv, stdin = '') {
    const zeilen = [];
    let code;
    try {
      code = await runCli(argv, {
        env,
        cwd,
        out: (l) => zeilen.push(l),
        err: (l) => zeilen.push(`ERR: ${l}`),
        readStdin: async () => stdin,
      });
    } catch (fehler) {
      code = -1;
      zeilen.push(`EXCEPTION: ${String(fehler?.stack ?? fehler)}`);
    }
    ausgaben.push(...zeilen.map((z) => `  [${name}] ${z}`));
    schritte.push({ name, code });
    log(`Schritt »${name}« → Exit ${code}`);
    return code;
  }

  const agent = { name: 'claude-code', version: '1.0.0', model: 'claude-opus' };

  // 1) Kompletter Ingest-Zyklus (öffnet, füllt und finalisiert die Session).
  await run(
    'ingest:session.start',
    ['ingest', '--session', sessionId],
    ereignis({
      event_type: 'session.start',
      session_id: sessionId,
      agent,
      cwd,
      observed_at: '2026-07-15T10:00:00.000Z',
    }),
  );
  await run(
    'ingest:tool.post',
    ['ingest', '--session', sessionId],
    ereignis({
      event_type: 'tool.post',
      session_id: sessionId,
      agent,
      tool: {
        name: 'Bash',
        input: { command: 'echo hallo', description: 'Testkommando' },
        response: { exit_code: 0, stdout: 'hallo' },
      },
      duration_ms: 12,
    }),
  );
  await run(
    'ingest:prompt.user',
    ['ingest', '--session', sessionId],
    ereignis({
      event_type: 'prompt.user',
      session_id: sessionId,
      agent,
      prompt: 'Bitte lege eine Datei an.',
    }),
  );
  await run(
    'ingest:assistant.message',
    ['ingest', '--session', sessionId],
    ereignis({
      event_type: 'assistant.message',
      session_id: sessionId,
      agent,
      message: 'Erledigt: Datei angelegt.',
    }),
  );
  await run(
    'ingest:session.end',
    ['ingest', '--session', sessionId],
    ereignis({ event_type: 'session.end', session_id: sessionId, agent }),
  );

  // 2) Report (session.md neu erzeugen), 3) Verify, 4) Export, 5) Readiness.
  await run('report', ['report', sessionId]);
  await run('verify', ['verify', sessionId]);
  await run('export', ['export', sessionId]);
  await run('readiness', ['readiness']);

  // Aufräumen (die Beweislage steht in `versuche`/`schritte`).
  rmSync(home, { recursive: true, force: true });
  rmSync(cwd, { recursive: true, force: true });

  const fehlerhafteSchritte = schritte.filter((s) => s.code !== 0);
  const sauber = versuche.length === 0 && fehlerhafteSchritte.length === 0;

  if (jsonModus) {
    process.stdout.write(
      `${JSON.stringify(
        {
          ok: sauber,
          verbindungsversuche: versuche.length,
          versuche,
          schritte,
          fehlerhafteSchritte,
        },
        null,
        2,
      )}\n`,
    );
  } else {
    log('');
    for (const zeile of ausgaben) {
      process.stdout.write(`${zeile}\n`);
    }
    log('');
    if (versuche.length > 0) {
      log(`VERSTOSS: ${versuche.length} Netzwerk-Versuch(e) im Produktcode-Workflow:`);
      for (const v of versuche) {
        log(`  - ${v.api}${v.arg ? ` (${v.arg})` : ''} @ ${v.stelle}`);
      }
    }
    if (fehlerhafteSchritte.length > 0) {
      log(`FEHLER: ${fehlerhafteSchritte.length} Schritt(e) mit Exit ≠ 0:`);
      for (const s of fehlerhafteSchritte) {
        log(`  - ${s.name} → Exit ${s.code}`);
      }
    }
  }

  if (sauber) {
    log(
      `OK: kompletter Workflow (${schritte.length} Schritte) lief lokal durch, ` +
        `NULL Verbindungsversuche.`,
    );
    process.exit(0);
  }
  log('FEHLGESCHLAGEN, siehe oben.');
  process.exit(1);
}

// Nur ausführen, wenn direkt gestartet.
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((fehler) => {
    process.stderr.write(`${PRAEFIX} unerwarteter Fehler: ${String(fehler?.stack ?? fehler)}\n`);
    process.exit(1);
  });
}
