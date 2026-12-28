/**
 * Tests der reinen Beleg-Helfer (ohne DOM): Vollständigkeit der
 * Pflichtfelder und die Formatierung (kein Port, Selbsttest-
 * Status, Hash-Ketten-Übersicht).
 */

import { describe, expect, it } from 'vitest';

import type { BelegInfo, SelftestOutcome } from '../shared/types.js';
import { BELEG_PFLICHTFELDER, belegZeilen, hashKetteText, letzterSelbsttestText } from './beleg.js';

function baueBeleg(overrides: Partial<BelegInfo> = {}): BelegInfo {
  return {
    produktVersion: '0.1.0',
    buildHash: null,
    sbomHash: null,
    installationspfad: '/app',
    auditDatenpfad: '/daten',
    aktiveAdapter: [
      {
        name: 'Claude Code',
        status: 'aktiv (Hooks installiert)',
        erfassungsgrad: 'Vollständiger Lebenszyklus über Command-Hooks.',
      },
    ],
    hooks: [],
    portOffen: false,
    portHinweis: 'Kein Port offen. AuditWall startet keinen Server und lauscht auf keinem Port.',
    netzwerkzugriffeBeobachtet: false,
    netzwerkHinweis: 'Keine Netzwerkzugriffe von AuditWall beobachtet.',
    letzterSelbsttest: null,
    redaktionsmodus: 2,
    redaktionsmodusLabel: '2: Standard (Inhalte redigiert)',
    hashKette: { sessions: 3, gueltig: 2, ungueltig: 1 },
    signaturstatus: 'Kein Signierschlüssel vorhanden.',
    fingerprint: null,
    exportStatus: { packs: 0 },
    agentCloudHinweis: 'AuditWall sendet keine Daten.',
    freeForeverHinweis: 'Keine Lizenz, kein Account, keine Telemetrie, keine Bezahlschranke.',
    ...overrides,
  };
}

const identZeit = (iso: string): string => iso;

describe('belegZeilen (Pflichtfelder)', () => {
  it('enthält alle geforderten Beschriftungen', () => {
    const labels = belegZeilen(baueBeleg(), identZeit).map((z) => z.label);
    for (const feld of BELEG_PFLICHTFELDER) {
      // Adapter/Hook-Detail wird gesondert gerendert; hier prüfen wir die Kernzeilen.
      if (feld === 'Hook-Konfiguration') {
        continue;
      }
      expect(labels).toContain(feld);
    }
  });

  it('zeigt den Port-Status ehrlich als „kein Port offen"', () => {
    const zeile = belegZeilen(baueBeleg(), identZeit).find((z) => z.label === 'Port-Status');
    expect(zeile?.wert).toContain('Kein Port offen');
  });

  it('stellt noch nicht befüllte Felder ehrlich dar (nicht erfunden)', () => {
    const zeilen = belegZeilen(baueBeleg({ buildHash: null, sbomHash: null }), identZeit);
    expect(zeilen.find((z) => z.label === 'Build-Hash')?.wert).toBe(
      'nicht hinterlegt (kein Release-Build)',
    );
    expect(zeilen.find((z) => z.label === 'SBOM-Hash')?.wert).toBe('nicht gefunden');
  });

  it('spiegelt einen befüllten Build-/SBOM-Hash wider, sobald vorhanden', () => {
    const zeilen = belegZeilen(
      baueBeleg({ buildHash: 'sha256:aaa', sbomHash: 'sha256:bbb' }),
      identZeit,
    );
    expect(zeilen.find((z) => z.label === 'Build-Hash')?.wert).toBe('sha256:aaa');
    expect(zeilen.find((z) => z.label === 'SBOM-Hash')?.wert).toBe('sha256:bbb');
  });
});

describe('letzterSelbsttestText', () => {
  it('ist ehrlich, wenn noch kein Selbsttest lief', () => {
    expect(letzterSelbsttestText(baueBeleg(), identZeit)).toBe('noch nicht durchgeführt');
  });

  it('zeigt Zeitpunkt und Ergebnis', () => {
    const text = (outcome: SelftestOutcome): string =>
      letzterSelbsttestText(
        baueBeleg({ letzterSelbsttest: { ranAt: '2026-07-06T10:00:00Z', outcome } }),
        identZeit,
      );
    expect(text('bestanden')).toContain('bestanden');
    expect(text('fehlgeschlagen')).toContain('fehlgeschlagen');
    expect(text('unvollstaendig')).toContain('unvollständig');
  });
});

describe('hashKetteText', () => {
  it('fasst gültige/ungültige Sessions ehrlich zusammen', () => {
    expect(hashKetteText(baueBeleg())).toBe('3 Session(s): 2 gültig, 1 ungültig');
  });
});
