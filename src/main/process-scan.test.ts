/**
 * Tests der reinen OS-Prozess-Erkennungs-Parser (headless, ohne Electron und
 * ohne echten Prozess-Spawn) — Teil von `npm run verify`.
 *
 * Geprüft:
 *   - Claude-Code-Prozesse werden aus einer pgrep/ps-Ausgabe erkannt,
 *   - Fremdprozesse (inkl. eigener auditwall-Hook, pgrep, claude-in-chrome) werden
 *     ignoriert,
 *   - das cwd wird aus der lsof-`-F`-Ausgabe extrahiert,
 *   - die Verdrahtung (scanRunningClaudeSessions) über einen injizierten Scanner
 *     liefert nur Sessions mit auflösbarem Arbeitsverzeichnis.
 */

import { describe, expect, it } from 'vitest';

import {
  istClaudeCodeKommando,
  parseAgentProcessList,
  parseLsofCwd,
  scanRunningClaudeSessions,
  type ProcessScanner,
} from './process-scan.js';

describe('istClaudeCodeKommando: Erkennung/Ausschluss', () => {
  it('erkennt typische Claude-Code-Kommandozeilen', () => {
    expect(istClaudeCodeKommando('/usr/local/bin/node /opt/claude-code/cli.js')).toBe(true);
    expect(istClaudeCodeKommando('node /home/x/.npm/@anthropic-ai/claude-code/cli.js')).toBe(true);
    expect(istClaudeCodeKommando('claude')).toBe(true);
    expect(istClaudeCodeKommando('/usr/local/bin/claude --resume')).toBe(true);
  });

  it('ignoriert Fremdprozesse und Sonderfälle', () => {
    expect(istClaudeCodeKommando('/usr/bin/node /app/server.js')).toBe(false);
    expect(istClaudeCodeKommando('vim notes.md')).toBe(false);
    expect(istClaudeCodeKommando('')).toBe(false);
    // Eigener Aufzeichnungs-Hook (läuft ebenfalls unter node) NIE als Session.
    expect(istClaudeCodeKommando('node /opt/app/hooks/auditwall-hook.mjs')).toBe(false);
    // Der Erkennungsaufruf selbst.
    expect(istClaudeCodeKommando('pgrep -fl claude')).toBe(false);
    expect(istClaudeCodeKommando('grep claude')).toBe(false);
    // Browser-Integration ist keine Coding-Session.
    expect(istClaudeCodeKommando('node /opt/claude-in-chrome/index.js')).toBe(false);
  });
});

describe('parseAgentProcessList', () => {
  it('extrahiert nur die PIDs der Claude-Code-Prozesse', () => {
    const text = [
      '  501 /usr/local/bin/node /opt/claude-code/cli.js',
      '  777 vim README.md',
      '  888 node /app/hooks/auditwall-hook.mjs',
      '1234 claude --resume',
      'gibberish-ohne-pid',
    ].join('\n');
    expect(parseAgentProcessList(text)).toEqual([{ pid: 501 }, { pid: 1234 }]);
  });

  it('fasst doppelte PIDs zusammen und ignoriert Kopf-/Leerzeilen', () => {
    const text = ['PID COMMAND', '', '42 claude', '42 claude', '0 claude', '-5 claude'].join('\n');
    expect(parseAgentProcessList(text)).toEqual([{ pid: 42 }]);
  });
});

describe('parseLsofCwd', () => {
  it('liefert den cwd-Pfad aus der lsof-Maschinen-Ausgabe (-Fn)', () => {
    const text = ['p1234', 'fcwd', 'n/Users/foo/mein-projekt', ''].join('\n');
    expect(parseLsofCwd(text)).toBe('/Users/foo/mein-projekt');
  });

  it('liefert null ohne n-Zeile', () => {
    expect(parseLsofCwd('p1234\nfcwd\n')).toBeNull();
    expect(parseLsofCwd('')).toBeNull();
  });
});

describe('scanRunningClaudeSessions: Verdrahtung (injizierter Scanner)', () => {
  it('kombiniert Prozessliste + cwd zu laufenden Sessions', () => {
    const scanner: ProcessScanner = {
      listAgentProcesses: () =>
        ['501 node /opt/claude-code/cli.js', '999 vim x', '1234 claude'].join('\n'),
      processCwd: (pid) =>
        pid === 501
          ? 'p501\nfcwd\nn/Users/a/proj-a\n'
          : pid === 1234
            ? 'p1234\nfcwd\nn/Users/b/proj-b\n'
            : '',
    };
    expect(scanRunningClaudeSessions(scanner)).toEqual([
      { pid: 501, projectPath: '/Users/a/proj-a' },
      { pid: 1234, projectPath: '/Users/b/proj-b' },
    ]);
  });

  it('lässt Sessions ohne auflösbares cwd aus und liefert bei Scan-Fehler leer', () => {
    const ohneCwd: ProcessScanner = {
      listAgentProcesses: () => '501 claude',
      processCwd: () => null,
    };
    expect(scanRunningClaudeSessions(ohneCwd)).toEqual([]);

    const scanFehler: ProcessScanner = {
      listAgentProcesses: () => null,
      processCwd: () => 'n/irgendwo',
    };
    expect(scanRunningClaudeSessions(scanFehler)).toEqual([]);
  });
});
