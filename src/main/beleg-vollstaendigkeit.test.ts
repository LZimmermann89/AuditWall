/**
 * Vertrauensfelder der Beleg-Ansicht (headless, Teil von `npm run verify`): Der ECHTE `getBelegInfo` (audit-service, denselben Code ruft der IPC-Handler
 * auf) liefert ALLE Vertrauensfelder. Leere Felder (Build-Hash und SBOM-Hash
 * ohne Release-Build; letzter Selbsttest, wenn keiner lief) sind `null`.
 *
 * Die tabellarische Darstellung dieser Felder prüft der reine Render-Helfer
 * `belegZeilen` in `src/renderer/beleg.test.ts` (dort auch die
 * Anzeige der leeren Felder) — getrennt, um die Projekt-Grenze
 * main ↔ renderer im `tsc -b` nicht zu überschreiten.
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { installCodexHooks } from '@auditwall/codex-adapter';

import type { BelegOptions } from './audit-service.js';
import { getBelegInfo, getSessionDetail } from './audit-service.js';
import { getSetupStatus } from './setup-service.js';
import { baueSession } from './testing.js';

let root: string;
let home: string;
let cwd: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-beleg-'));
  home = mkdtempSync(path.join(os.tmpdir(), 'auditwall-home-'));
  cwd = mkdtempSync(path.join(os.tmpdir(), 'auditwall-cwd-'));
});

afterEach(() => {
  for (const p of [root, home, cwd]) {
    rmSync(p, { recursive: true, force: true });
  }
});

function belegOptions(): BelegOptions {
  return {
    productVersion: '0.1.0-test',
    installationsPfad: '/opt/auditwall',
    home,
    cwd,
    // Build-Hash ist im Test (wie in echten Nicht-Release-Builds) noch nicht befüllt.
    buildHash: null,
  };
}

describe('getBelegInfo: vollständig UND ehrlich', () => {
  it('findet die Codex-Hooks auch im Ordner aus CODEX_HOME', () => {
    const codexHome = path.join(home, 'eigenes-codex');
    installCodexHooks({
      settingsPath: path.join(codexHome, 'hooks.json'),
      command: 'auditwall hook --codex',
    });
    const status = (opts: BelegOptions): string | undefined =>
      getBelegInfo(root, opts).aktiveAdapter.find((a) => a.name === 'Codex')?.status;
    expect(status({ ...belegOptions(), codexHome })).not.toContain('nicht installiert');
    expect(status(belegOptions())).toContain('nicht installiert');
  });

  it('liefert alle Felder für eine reale Session', () => {
    baueSession(root, { sessionId: 'beleg-s1', anzahl: 3, finalisieren: true });
    const info = getBelegInfo(root, belegOptions());

    // 1) Produktversion / Pfade (befüllt)
    expect(info.produktVersion).toBe('0.1.0-test');
    expect(info.installationspfad).toBe('/opt/auditwall');
    expect(info.auditDatenpfad).toBe(root);

    // 2) Adapter + Hook-Konfiguration (vorhanden, „nicht installiert")
    expect(info.aktiveAdapter.map((a) => a.name)).toEqual(
      expect.arrayContaining(['Claude Code', 'Codex']),
    );
    // Jeder Adapter trägt einen Erfassungsgrad-Hinweis;
    // der Codex-Hinweis nennt, was Codex nicht liefert.
    for (const a of info.aktiveAdapter) {
      expect(a.erfassungsgrad.length).toBeGreaterThan(0);
    }
    const codexAdapter = info.aktiveAdapter.find((a) => a.name === 'Codex');
    expect(codexAdapter?.erfassungsgrad).toContain('ohne Exit-Codes und Websuche');
    // Codex ist jetzt real verfügbar (nicht mehr „geplant"), aber im Test nicht installiert.
    expect(codexAdapter?.status).toContain('nicht installiert');
    expect(info.hooks).toHaveLength(2);
    expect(info.hooks.map((h) => h.scope).sort()).toEqual(['project', 'user']);
    for (const h of info.hooks) {
      expect(h.installiert).toBe(false); // kein settings.json im Test-Home/-cwd
    }

    // 3) Port-Status: „kein Port offen" (absolut, immer)
    expect(info.portOffen).toBe(false);
    expect(info.portHinweis).toContain('Kein Port offen');
    expect(info.netzwerkzugriffeBeobachtet).toBe(false);
    expect(info.netzwerkHinweis.length).toBeGreaterThan(0);

    // 4) Redaktionsmodus + Label
    expect(typeof info.redaktionsmodus).toBe('number');
    expect(info.redaktionsmodusLabel.length).toBeGreaterThan(0);

    // 5) Hash-Ketten-Status: die eine finalisierte Session ist gültig
    expect(info.hashKette).toEqual({ sessions: 1, gueltig: 1, ungueltig: 0 });

    // 6) Signaturstatus (Text vorhanden; ohne Schlüssel ist der Fingerprint null)
    expect(info.signaturstatus.length).toBeGreaterThan(0);
    expect(info.fingerprint).toBeNull();

    // 7) Export-Status
    expect(info.exportStatus).toEqual({ packs: 0 });

    // 8) Ehrliche Hinweise (Agent-Cloud + Free-Forever) — wortgetreu vorhanden
    expect(info.agentCloudHinweis.length).toBeGreaterThan(0);
    expect(info.freeForeverHinweis).toContain('keine Bezahlschranke');
  });

  it('erfindet keine noch nicht befüllten Felder (Build-Hash/SBOM-Hash/Selbsttest = null)', () => {
    baueSession(root, { sessionId: 'beleg-s2', anzahl: 2, finalisieren: true });
    const info = getBelegInfo(root, belegOptions());
    // Feld-vor-Befüllung-Muster: vorhanden, aber leer (null), nicht erfunden.
    expect(info.buildHash).toBeNull();
    expect(info.sbomHash).toBeNull();
    // Kein Netzwerk-Selbsttest im Manifest → null (nicht „bestanden").
    expect(info.letzterSelbsttest).toBeNull();
  });

  it('nennt den jüngsten Selbsttest mit seinem wirklichen Ausgang', () => {
    const frueher = { ran_at: '2026-07-05T10:00:00.000Z', passed: true };
    baueSession(root, { sessionId: 'st-alt', networkSelftest: frueher });
    expect(getBelegInfo(root, belegOptions()).letzterSelbsttest?.outcome).toBe('bestanden');
    expect(
      getSetupStatus({ root, home, cwd, nodePath: null, nodeZuAlt: null, hookScriptPath: '' })
        .lastSelftest?.outcome,
    ).toBe('bestanden');

    const jetzt = {
      ran_at: '2026-12-26T10:00:00.000Z',
      passed: false,
      outcome: 'unvollstaendig',
    } as const;
    baueSession(root, { sessionId: 'st-neu', networkSelftest: jetzt });
    const erwartet = { ranAt: jetzt.ran_at, outcome: 'unvollstaendig' };
    expect(getBelegInfo(root, belegOptions()).letzterSelbsttest).toEqual(erwartet);
    expect(
      getSetupStatus({ root, home, cwd, nodePath: null, nodeZuAlt: null, hookScriptPath: '' })
        .lastSelftest,
    ).toEqual(erwartet);
    expect(getSessionDetail(root, 'st-neu').networkSelftest?.outcome).toBe('unvollstaendig');
  });

  it('zählt eine manipulierte Session als „ungültig" im Hash-Ketten-Status', () => {
    baueSession(root, { sessionId: 'gut', anzahl: 3, finalisieren: true });
    const kaputt = baueSession(root, { sessionId: 'kaputt', anzahl: 3, finalisieren: true });
    // Eine Ereigniszeile fälschen → verifyChain schlägt fehl.
    faelscheEventsZeile(path.join(kaputt, 'events.jsonl'));
    const info = getBelegInfo(root, belegOptions());
    expect(info.hashKette.sessions).toBe(2);
    expect(info.hashKette.ungueltig).toBe(1);
    expect(info.hashKette.gueltig).toBe(1);
  });
});

/** Fälscht eine mittlere Zeile einer events.jsonl-Datei (Hashes unangetastet). */
function faelscheEventsZeile(eventsPfad: string): void {
  const zeilen = readFileSync(eventsPfad, 'utf8')
    .split('\n')
    .filter((z) => z !== '');
  const ziel = 1;
  const event = JSON.parse(zeilen[ziel] as string) as { risk?: { score?: number } };
  event.risk = { ...(event.risk ?? {}), score: 9999 };
  zeilen[ziel] = JSON.stringify(event);
  writeFileSync(eventsPfad, `${zeilen.join('\n')}\n`);
}
