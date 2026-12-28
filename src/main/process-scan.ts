/**
 * OS-Prozess-Erkennung laufender Claude-Code-Sessions (best-effort, read-only).
 *
 * SICHERHEITSLEITPLANKE (Vertrauensgrenze 1): Es werden AUSSCHLIESSLICH FESTE
 * Binaries (`pgrep`/`ps`/`lsof`) mit FESTEN Argumenten über `spawnSync` OHNE
 * Shell aufgerufen. Es fließt KEIN Renderer-/Nutzerwert in die Kommandozeile —
 * das einzige variable Argument ist eine PID, die zuvor aus der eigenen
 * Prozessliste als Ganzzahl geparst wurde. Fehlt ein Binary oder schlägt der
 * Aufruf fehl, wird ein LEERES Ergebnis geliefert (kein Absturz).
 *
 * Die reinen Parser (`parseAgentProcessList`, `parseLsofCwd`) sind von
 * der ungetesteten `spawnSync`-Hülle ({@link spawnProcessScanner}) getrennt und
 * unter vitest headless prüfbar. `scanRunningClaudeSessions` verdrahtet beide
 * über einen injizierbaren {@link ProcessScanner} — dadurch ist auch die
 * Verdrahtungslogik (ohne echten Prozess-Spawn) testbar.
 *
 * GRENZE: Prozess-Erkennung über die Kommandozeile ist eine Heuristik.
 * Sie kann eine Session verpassen (ungewöhnlicher Start) oder einen Fremdprozess
 * zeigen (ein anderes Programm mit »claude« in der Kommandozeile). Das ist im UI
 * zu benennen; sicherheitskritisch ist die Erkennung nicht (sie liefert
 * nur Anzeige-/Allowlist-Kandidaten, das Schreiben ist separat abgesichert).
 */

import { spawnSync } from 'node:child_process';

/** Ein aus der Prozessliste erkannter Agent-Prozess (nur die PID). */
export interface AgentProcess {
  pid: number;
}

/** Ein laufender Agent-Prozess samt (aufgelöstem) Arbeitsverzeichnis. */
export interface RawRunningSession {
  pid: number;
  /** Arbeitsverzeichnis (cwd) des Prozesses — der Projektpfad. */
  projectPath: string;
}

/**
 * Prüft, ob eine Kommandozeile (die argv-Konkatenation eines Prozesses) zu einer
 * Claude-Code-Session gehört. konservativ und mit klaren Ausschlüssen,
 * damit weder der eigene Auditor-Hook noch Such-/Browser-Werkzeuge fälschlich
 * als Session zählen.
 *
 * Positive Signaturen:
 *   - `claude-code` bzw. `@anthropic-ai/claude` irgendwo in der Kommandozeile,
 *   - der Basisname des aufgerufenen Programms (argv[0]) ist `claude`/`claude.exe`,
 *   - `claude` tritt als eigenständiges Programm-Token auf (z. B. hinter einem
 *     Pfadtrenner oder Leerzeichen).
 *
 * Ausschlüsse (immer false):
 *   - `auditwall` (unser eigener Aufzeichnungs-Hook läuft ebenfalls unter node),
 *   - `pgrep`/`grep` (der Erkennungsaufruf selbst),
 *   - `claude-in-chrome` (Browser-Integration, keine Coding-Session).
 */
export function istClaudeCodeKommando(cmdline: string): boolean {
  const wert = cmdline.trim();
  if (wert === '') {
    return false;
  }
  const lower = wert.toLowerCase();

  // Ausschlüsse zuerst (Vorrang vor jeder positiven Signatur).
  if (lower.includes('auditwall')) {
    return false;
  }
  if (lower.includes('claude-in-chrome')) {
    return false;
  }
  if (/(?:^|[\s/\\])(?:pgrep|grep)(?:\s|$)/.test(lower)) {
    return false;
  }

  // Positive Signaturen.
  if (lower.includes('claude-code') || lower.includes('anthropic-ai/claude')) {
    return true;
  }
  const argv0 = wert.split(/\s+/)[0] ?? '';
  const basis = (argv0.split(/[\\/]/).pop() ?? '').toLowerCase();
  if (basis === 'claude' || basis === 'claude.exe') {
    return true;
  }
  // `claude` als eigenständiges Programm-Token (Zeilenanfang, hinter Whitespace
  // oder Pfadtrenner), gefolgt von Ende/Whitespace — index-basiert, kein ReDoS.
  return /(?:^|[\s/\\])claude(?:\s|$)/.test(lower);
}

/**
 * Parst eine Prozesslisten-Ausgabe (`pgrep -fl …` bzw. `ps …`, jeweils Zeilen
 * der Form `<pid> <kommandozeile>`) in die Liste der Claude-Code-Prozesse.
 * Fremdprozesse, Kopf-/Leerzeilen und Nicht-Claude-Zeilen werden übersprungen;
 * doppelte PIDs werden zusammengefasst. Rein und deterministisch.
 */
export function parseAgentProcessList(text: string): AgentProcess[] {
  const out: AgentProcess[] = [];
  const gesehen = new Set<number>();
  for (const zeile of text.split('\n')) {
    const m = /^\s*(\d+)\s+(.*)$/.exec(zeile);
    if (m === null) {
      continue; // keine „<pid> <kommandozeile>"-Zeile (z. B. Kopfzeile)
    }
    const pid = Number(m[1]);
    if (!Number.isInteger(pid) || pid <= 0) {
      continue;
    }
    const kommandozeile = (m[2] ?? '').trim();
    if (!istClaudeCodeKommando(kommandozeile)) {
      continue;
    }
    if (gesehen.has(pid)) {
      continue;
    }
    gesehen.add(pid);
    out.push({ pid });
  }
  return out;
}

/**
 * Parst die `lsof -a -p <pid> -d cwd -Fn`-Ausgabe (Maschinenformat `-F`): jede
 * Zeile ist mit einem Feld-Kennbuchstaben präfigiert; das cwd steht in der
 * `n`-Zeile (Name). Liefert den ersten nicht-leeren `n`-Wert oder `null`.
 * Rein und deterministisch.
 */
export function parseLsofCwd(text: string): string | null {
  for (const zeile of text.split('\n')) {
    if (zeile.startsWith('n')) {
      const pfad = zeile.slice(1).trim();
      if (pfad !== '') {
        return pfad;
      }
    }
  }
  return null;
}

/**
 * Injizierbare, betriebssystemnahe Prozess-Abfragen. Die einzige echte
 * Implementierung ist {@link spawnProcessScanner} (ungetestete `spawnSync`-Hülle);
 * Tests injizieren eine Attrappe mit vorbereiteten Ausgaben, sodass die
 * Verdrahtungslogik ohne echten Prozess-Spawn prüfbar bleibt.
 */
export interface ProcessScanner {
  /** Rohe Prozessliste (`pgrep -fl claude` bzw. `ps`) oder null bei Fehler. */
  listAgentProcesses(): string | null;
  /** Rohe `lsof`-cwd-Ausgabe für eine PID oder null bei Fehler. */
  processCwd(pid: number): string | null;
}

/** Zeit-Deckel je externem Aufruf (ms) — hängt nie unbegrenzt. */
const SPAWN_TIMEOUT_MS = 4000;

/** Ausgabe-Deckel je Aufruf (Bytes) — begrenzt Speicher bei riesiger Prozessliste. */
const SPAWN_MAX_BUFFER = 8 * 1024 * 1024;

/**
 * Führt ein FESTES Binary mit einem FESTEN Argument-Array OHNE Shell aus und
 * liefert dessen stdout (oder null bei Fehler/fehlendem Binary). Keine
 * `shell`-Option (Default: keine Shell); es gibt keinen Nutzerwert in argv.
 */
function runFixed(bin: string, args: readonly string[]): string | null {
  try {
    const res = spawnSync(bin, [...args], {
      encoding: 'utf8',
      timeout: SPAWN_TIMEOUT_MS,
      maxBuffer: SPAWN_MAX_BUFFER,
      windowsHide: true,
    });
    if (res.error !== undefined && res.error !== null) {
      return null;
    }
    if (res.status !== 0 && (res.stdout === undefined || res.stdout === '')) {
      // Nicht-null-Status ohne Ausgabe (z. B. „kein Treffer") → nichts zu parsen.
      return null;
    }
    return typeof res.stdout === 'string' ? res.stdout : null;
  } catch {
    return null;
  }
}

/**
 * Reale Prozess-Erkennung über feste Binaries (macOS/Linux). `pgrep`/`lsof`
 * existieren unter Windows nicht → dort liefert der Scanner leer (best-effort,
 * kein Absturz). Alle Argumente sind Literale; die PID ist eine bereits geparste
 * Ganzzahl.
 */
export const spawnProcessScanner: ProcessScanner = {
  listAgentProcesses(): string | null {
    // Bevorzugt `pgrep -fl claude` (PID + Kommandozeile). Fällt es aus, `ps`.
    const pgrep = runFixed('pgrep', ['-fl', 'claude']);
    if (pgrep !== null && pgrep.trim() !== '') {
      return pgrep;
    }
    return runFixed('ps', ['-axww', '-o', 'pid=', '-o', 'command=']);
  },
  processCwd(pid: number): string | null {
    if (!Number.isInteger(pid) || pid <= 0) {
      return null;
    }
    return runFixed('lsof', ['-a', '-p', String(pid), '-d', 'cwd', '-Fn']);
  },
};

/**
 * Verdrahtet Prozessliste + cwd-Auflösung zu laufenden Claude-Code-Sessions.
 * Rein bezüglich des injizierten {@link ProcessScanner} (die reale Hülle ist
 * ungetestet, die Verdrahtung hier ist getestet). Sessions ohne auflösbares
 * Arbeitsverzeichnis werden ausgelassen.
 */
export function scanRunningClaudeSessions(scanner: ProcessScanner): RawRunningSession[] {
  const listText = scanner.listAgentProcesses();
  if (listText === null) {
    return [];
  }
  const out: RawRunningSession[] = [];
  for (const { pid } of parseAgentProcessList(listText)) {
    const cwdText = scanner.processCwd(pid);
    if (cwdText === null) {
      continue;
    }
    const projectPath = parseLsofCwd(cwdText);
    if (projectPath !== null) {
      out.push({ pid, projectPath });
    }
  }
  return out;
}
