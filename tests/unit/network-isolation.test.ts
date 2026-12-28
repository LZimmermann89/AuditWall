/**
 * Netzwerk-Isolationstest als Teil von `npm run verify` (headless, ohne Netz).
 *
 * Führt scripts/network-isolation-test.mjs als echten Kindprozess aus. Das
 * Skript vergiftet IN-PROCESS alle Netz-Module (net/tls/http/https/dgram/dns/
 * dns.promises/fetch) und lässt dann den KOMPLETTEN Kern-Workflow (ingest →
 * report → verify → export → readiness) rein lokal in einem tmp AUDITWALL_HOME
 * laufen. Dieser Test verankert die Kernaussage in der CI-Testsuite:
 *   - der ganze Fluss läuft vollständig durch (jeder Schritt Exit 0) UND
 *   - es gab NULL Verbindungsversuche.
 *
 * Voraussetzung: die Pakete sind gebaut (das Skript importiert `auditwall`);
 * in `npm run verify` läuft `typecheck`/`build` vor den Tests.
 */

import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const SKRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '../../scripts/network-isolation-test.mjs',
);

interface IsolationsBericht {
  ok: boolean;
  verbindungsversuche: number;
  versuche: Array<{ api: string; stelle: string }>;
  schritte: Array<{ name: string; code: number }>;
  fehlerhafteSchritte: Array<{ name: string; code: number }>;
}

describe('Netzwerk-Isolationstest (kompletter Workflow ohne Netz)', () => {
  it('läuft vollständig durch und stößt NULL Verbindungsversuche an', () => {
    const r = spawnSync(process.execPath, [SKRIPT, '--json'], {
      encoding: 'utf8',
      timeout: 120_000,
    });
    expect(r.error, String(r.error)).toBeUndefined();
    const bericht = JSON.parse(r.stdout) as IsolationsBericht;

    // Kein einziger Verbindungs-/Auflösungsversuch im Produktcode-Workflow.
    expect(bericht.verbindungsversuche, JSON.stringify(bericht.versuche)).toBe(0);
    // Jeder Workflow-Schritt lief erfolgreich durch (Exit 0).
    expect(bericht.fehlerhafteSchritte, JSON.stringify(bericht.fehlerhafteSchritte)).toEqual([]);
    // Der volle Zyklus wurde ausgeführt (5× ingest + report + verify + export + readiness).
    expect(bericht.schritte.length).toBe(9);
    expect(bericht.schritte.every((s) => s.code === 0)).toBe(true);
    expect(bericht.ok).toBe(true);
    // Der Prozess signalisiert Sauberkeit auch über den Exit-Code.
    expect(r.status).toBe(0);
  });
});
