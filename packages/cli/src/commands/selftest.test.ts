/**
 * Tests für `auditwall selftest` — der Test selbst läuft komplett offline
 * (läuft auch bei abgeschaltetem Netzwerk).
 */

import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions, loadSessionManifest, selftestOutcome } from '@auditwall/audit-store';

import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from '../testing/helpers.js';
import {
  gesamtergebnis,
  istNurLoopback,
  runNetworkSelftest,
  runSelftest,
  runtimeSocketCheck,
  staticNetworkScan,
  type SelftestCheck,
} from './selftest.js';

let t: TestCtx;

beforeEach(() => {
  t = makeTestCtx();
});

afterEach(() => {
  t.cleanup();
});

describe('auditwall selftest (CLI)', () => {
  it('läuft offline durch und meldet BESTANDEN (Exit 0)', async () => {
    expect(await run(t, ['selftest'])).toBe(0);
    const ausgabe = stdoutText(t);
    expect(ausgabe).toContain('Netzwerk-Selbsttest');
    expect(ausgabe).toContain('Statischer Selbst-Scan auf Netzwerk-APIs');
    expect(ausgabe).toContain('Laufzeit-Socket-Prüfung');
    expect(ausgabe).toContain('Manuelle Prüfwege');
    expect(ausgabe).toContain('Offline-Test');
    expect(ausgabe).toContain('Gesamtergebnis: BESTANDEN');
  });

  it('persistiert das Ergebnis mit --session als Event + manifest.network_selftest', async () => {
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'st1' }));
    t.stdoutLines.length = 0;

    expect(await run(t, ['selftest', '--session', 'st1'])).toBe(0);
    expect(stdoutText(t)).toContain('Ergebnis in Session gespeichert');

    const session = listSessions(t.root)[0];
    const dir = session?.sessionDir ?? '';
    const manifest = JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8')) as {
      network_selftest: { passed: boolean; outcome: string; ran_at: string } | null;
    };
    expect(manifest.network_selftest).not.toBeNull();
    expect(manifest.network_selftest?.passed).toBe(true);
    expect(manifest.network_selftest?.outcome).toBe('bestanden');

    const events = readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    expect(events).toContain('auditwall.selftest');

    // Kette bleibt gültig, Session weiter offen:
    t.stdoutLines.length = 0;
    expect(await run(t, ['verify', 'st1'])).toBe(0);
  });

  it('hält ein unvollständiges Ergebnis als unvollständig fest (Exit 1)', async () => {
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'un1' }));
    t.stdoutLines.length = 0;
    const args = {
      positionals: [],
      options: { session: 'un1' },
      flags: new Set<string>(),
    };
    const checks: SelftestCheck[] = [
      { id: 'statischer-scan', titel: 'Scan', status: 'uebersprungen', details: [] },
    ];
    const ranAt = '2026-12-26T10:00:00.000Z';
    expect(runSelftest(t.ctx, args, { outcome: 'unvollstaendig', ranAt, checks })).toBe(1);
    expect(stdoutText(t)).toContain('Scan: OHNE ERGEBNIS');
    expect(stdoutText(t)).toContain('Gesamtergebnis: UNVOLLSTÄNDIG');

    const dir = listSessions(t.root)[0]?.sessionDir ?? '';
    const manifest = loadSessionManifest(dir);
    expect(manifest.network_selftest).toMatchObject({ passed: false, outcome: 'unvollstaendig' });
    expect(readFileSync(path.join(dir, 'events.jsonl'), 'utf8')).toContain(
      'lokal ausgeführt: unvollständig.',
    );
    expect(await run(t, ['verify', 'un1'])).toBe(0);
  });

  it('verweigert das Persistieren in einer finalisierten Session (Exit 2)', async () => {
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.start', session_id: 'fin1' }));
    await run(t, ['ingest'], JSON.stringify({ event_type: 'session.end', session_id: 'fin1' }));
    expect(await run(t, ['selftest', '--session', 'fin1'])).toBe(2);
    expect(stderrText(t)).toContain('bereits finalisiert');
  });
});

describe('staticNetworkScan', () => {
  let fakeRepo: string;

  beforeEach(() => {
    fakeRepo = mkdtempSync(path.join(os.tmpdir(), 'auditwall-selftest-'));
  });

  afterEach(() => {
    rmSync(fakeRepo, { recursive: true, force: true });
  });

  /** baseDir zeigt auf …/packages/cli/src/commands innerhalb des Fake-Repos. */
  function fakeBaseDir(): string {
    const baseDir = path.join(fakeRepo, 'packages', 'cli', 'src', 'commands');
    mkdirSync(baseDir, { recursive: true });
    return baseDir;
  }

  it('meldet sauberen Code als bestanden', () => {
    const baseDir = fakeBaseDir();
    writeFileSync(
      path.join(fakeRepo, 'packages', 'cli', 'src', 'brav.ts'),
      "export const x = 'nur lokale Dateiarbeit';\n",
      'utf8',
    );
    const check = staticNetworkScan(baseDir);
    expect(check.status).toBe('bestanden');
  });

  it('findet Netzwerk-API-Nutzung in Paket-Quellen (node:http)', () => {
    const baseDir = fakeBaseDir();
    const boese = path.join(fakeRepo, 'packages', 'evil', 'src');
    mkdirSync(boese, { recursive: true });
    writeFileSync(
      path.join(boese, 'leak.ts'),
      "import http from 'node:http';\nexport const h = http;\n",
      'utf8',
    );
    const check = staticNetworkScan(baseDir);
    expect(check.status).toBe('fehlgeschlagen');
    expect(check.details.join('\n')).toContain('node-http-modul');
    expect(check.details.join('\n')).toContain('leak.ts');
  });

  it('scannt aus dem gebündelten app-dist/ die Repo-Pakete (Regression: früher fälschlich das Home-Verzeichnis)', () => {
    // Bundle-Standort der Desktop-App: <repo>/app-dist (NICHT unter packages/).
    // Die frühere feste »../..«-Rechnung landete von hier im Elternverzeichnis
    // (Home) und scannte fremde Projekte → falsches »fehlgeschlagen« im Wizard.
    const appDist = path.join(fakeRepo, 'app-dist');
    mkdirSync(appDist, { recursive: true });
    // Kalibrierungs-Datei, damit findeRepoWurzel das Fake-Repo erkennt:
    mkdirSync(path.join(fakeRepo, 'packages', 'cli', 'src'), { recursive: true });
    const boese = path.join(fakeRepo, 'packages', 'evil', 'src');
    mkdirSync(boese, { recursive: true });
    writeFileSync(
      path.join(boese, 'leak.ts'),
      "import net from 'node:net';\nexport const n = net;\n",
      'utf8',
    );

    // Vom app-dist-Standort aus MUSS der Scan die Repo-Pakete (fakeRepo/packages)
    // erreichen und die Netz-Nutzung finden — ohne den Fix wäre die Wurzel falsch
    // aufgelöst worden und diese Datei nicht gescannt (falsches »bestanden«).
    const check = staticNetworkScan(appDist);
    expect(check.status).toBe('fehlgeschlagen');
    expect(check.details.join('\n')).toContain('leak.ts');
  });

  it('meldet einen Scan ohne gefundenen Programmcode als ohne Ergebnis', () => {
    const check = staticNetworkScan(fakeRepo);
    expect(check.status).toBe('uebersprungen');
    expect(check.details.join('\n')).toContain('0 Dateien');
  });

  /** Baut die Ordner der ausgelieferten App nach: `app-dist/` und `hooks/`, kein Quellcode. */
  async function fakeApp(name = 'auditwall'): Promise<string> {
    const appDist = path.join(fakeRepo, 'app-dist');
    mkdirSync(path.join(fakeRepo, 'hooks'), { recursive: true });
    writeFileSync(path.join(fakeRepo, 'package.json'), JSON.stringify({ name }), 'utf8');
    writeFileSync(path.join(fakeRepo, 'hooks', 'hook.mjs'), 'export {};\n', 'utf8');
    // Das echte Bündel enthält diesen Scanner samt seinen Suchmustern.
    await build({
      entryPoints: [fileURLToPath(new URL('./selftest.ts', import.meta.url))],
      outfile: path.join(appDist, 'main.mjs'),
      bundle: true,
      packages: 'external',
      platform: 'node',
      format: 'esm',
      logLevel: 'silent',
    });
    return appDist;
  }

  it('prüft in der ausgelieferten App den gebündelten Code samt Hook', async () => {
    const appDist = await fakeApp();
    const sauber = staticNetworkScan(appDist);
    expect(sauber.status).toBe('bestanden');
    expect(sauber.details[0]).toContain('2 Datei(en) geprüft');

    writeFileSync(
      path.join(fakeRepo, 'hooks', 'hook.mjs'),
      'import tls from "node:tls";\n',
      'utf8',
    );
    expect(staticNetworkScan(appDist).status).toBe('fehlgeschlagen');
  });

  it('liest nie ein fremdes Programm mit gleichem Aufbau', async () => {
    const check = staticNetworkScan(await fakeApp('andere-app'));
    expect(check.status).toBe('uebersprungen');
  });

  it('prüft im Quellbaum auch die App und ihre Oberfläche', () => {
    const baseDir = fakeBaseDir();
    mkdirSync(path.join(fakeRepo, 'src', 'renderer'), { recursive: true });
    writeFileSync(
      path.join(fakeRepo, 'src', 'renderer', 'app.tsx'),
      'export const x = new XMLHttpRequest();\n',
      'utf8',
    );
    const check = staticNetworkScan(baseDir);
    expect(check.status).toBe('fehlgeschlagen');
    expect(check.details.join('\n')).toContain('app.tsx');
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'gilt nicht als bestanden, wenn sich ein Teil nicht lesen lässt',
    () => {
      const baseDir = fakeBaseDir();
      const src = path.join(fakeRepo, 'packages', 'cli', 'src');
      writeFileSync(path.join(src, 'brav.ts'), 'export {};\n', 'utf8');
      writeFileSync(path.join(src, 'zu.ts'), 'export {};\n', { encoding: 'utf8', mode: 0o000 });
      mkdirSync(path.join(src, 'gesperrt'), { mode: 0o000 });
      const check = staticNetworkScan(baseDir);
      chmodSync(path.join(src, 'gesperrt'), 0o700);
      expect(check.status).toBe('uebersprungen');
      expect(check.details[0]).toContain('1 Datei(en) ohne Treffer geprüft, aber 2');
      expect(check.details.join('\n')).toContain('zu.ts');
    },
  );

  it('findet fetch-Aufrufe in Hook-Skripten', () => {
    const baseDir = fakeBaseDir();
    const hooks = path.join(fakeRepo, 'hooks');
    mkdirSync(hooks, { recursive: true });
    writeFileSync(path.join(hooks, 'hook.mjs'), "await fetch('irgendwohin');\n", 'utf8');
    const check = staticNetworkScan(baseDir);
    expect(check.status).toBe('fehlgeschlagen');
    expect(check.details.join('\n')).toContain('fetch-aufruf');
  });

  it('nimmt Selbsttest- und Testdateien vom Scan aus', () => {
    const baseDir = fakeBaseDir();
    const src = path.join(fakeRepo, 'packages', 'cli', 'src');
    writeFileSync(
      path.join(src, 'commands', 'selftest.ts'),
      'const muster = /[\'"]node:http[\'"]/;\nexport { muster };\n',
      'utf8',
    );
    writeFileSync(
      path.join(src, 'irgendwas.test.ts'),
      "import http from 'node:http';\nexport const h = http;\n",
      'utf8',
    );
    writeFileSync(path.join(src, 'brav.ts'), 'export {};\n', 'utf8');
    const check = staticNetworkScan(baseDir);
    expect(check.status).toBe('bestanden');
    expect(check.details[0]).toContain('1 Datei(en) geprüft');
  });
});

describe('istNurLoopback (Laufzeit-Prüfung nimmt Loopback aus)', () => {
  it('nimmt eine Loopback-Verbindung aus (127.0.0.1->127.0.0.1, z. B. DevTools/Test-Harness)', () => {
    expect(
      istNurLoopback(
        'Electron 123 user 50u IPv4 0x1 0t0 TCP 127.0.0.1:58442->127.0.0.1:9000 (ESTABLISHED)',
      ),
    ).toBe(true);
  });
  it('nimmt einen Loopback-Listen-Socket und ::1 aus', () => {
    expect(istNurLoopback('node 1 u 3u IPv4 0x1 0t0 TCP 127.0.0.1:12345 (LISTEN)')).toBe(true);
    expect(istNurLoopback('node 1 u 4u IPv6 0x1 0t0 TCP [::1]:12345 (LISTEN)')).toBe(true);
  });
  it('nimmt einen extern erreichbaren Port NICHT aus (*:8080 LISTEN)', () => {
    expect(istNurLoopback('node 1 u 5u IPv4 0x1 0t0 TCP *:8080 (LISTEN)')).toBe(false);
  });
  it('nimmt eine echte ausgehende Verbindung NICHT aus (öffentliche IP)', () => {
    expect(
      istNurLoopback('node 1 u 6u IPv4 0x1 0t0 TCP 192.168.1.5:5555->1.2.3.4:443 (ESTABLISHED)'),
    ).toBe(false);
  });
  it('nimmt ein gebundenes UDP auf allen Interfaces NICHT aus (mDNS *:5353)', () => {
    expect(istNurLoopback('node 1 u 7u IPv4 0x1 0t0 UDP *:5353')).toBe(false);
  });
});

describe('runtimeSocketCheck', () => {
  it('überspringt nicht unterstützte Plattformen mit manuellem Hinweis', () => {
    const check = runtimeSocketCheck('win32', process.pid);
    expect(check.status).toBe('uebersprungen');
    expect(check.details.join('\n')).toContain('Ressourcenmonitor');
  });

  it('läuft auf der aktuellen Plattform ohne Fehlschlag durch', () => {
    const check = runtimeSocketCheck();
    expect(['bestanden', 'uebersprungen']).toContain(check.status);
  });
});

describe('gesamtergebnis', () => {
  const mit = (...stati: Array<SelftestCheck['status']>): SelftestCheck[] =>
    stati.map((status) => ({ id: 'statischer-scan', titel: 'x', status, details: [] }));

  it('ist nur bestanden, wenn jede Prüfung gelaufen ist', () => {
    expect(gesamtergebnis(mit('bestanden', 'bestanden', 'hinweis'))).toBe('bestanden');
    expect(gesamtergebnis(mit('uebersprungen', 'bestanden', 'hinweis'))).toBe('unvollstaendig');
    expect(gesamtergebnis(mit('bestanden', 'uebersprungen'))).toBe('unvollstaendig');
    expect(gesamtergebnis(mit('uebersprungen', 'fehlgeschlagen'))).toBe('fehlgeschlagen');
  });
});

describe('selftestOutcome', () => {
  it('liest auch Ergebnisse früherer Versionen', () => {
    const ran_at = '2026-07-06T00:00:00.000Z';
    expect(selftestOutcome({ ran_at, passed: true })).toBe('bestanden');
    expect(selftestOutcome({ ran_at, passed: false })).toBe('fehlgeschlagen');
    expect(selftestOutcome({ ran_at, passed: false, outcome: 'unvollstaendig' })).toBe(
      'unvollstaendig',
    );
  });
});

describe('runNetworkSelftest', () => {
  it('aggregiert alle Checks und besteht im echten Repo', () => {
    const ergebnis = runNetworkSelftest();
    expect(ergebnis.checks).toHaveLength(3);
    expect(ergebnis.outcome).toBe('bestanden');
    expect(ergebnis.ranAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });
});
