/**
 * Tests der reinen Export-Center-Helfer (ohne DOM): Beschriftungen der
 * Exportarten und die pfad-redigierte Ergebnisdarstellung (nur relative Pfade).
 */

import { describe, expect, it } from 'vitest';

import type { ExportResult } from '../shared/types.js';
import { exportArtBeschreibung, exportArtLabel, exportErgebnisText } from './exporte.js';

describe('exportArtLabel / exportArtBeschreibung', () => {
  it('liefert deutsche Labels je Exportart', () => {
    expect(exportArtLabel('audit-pack')).toContain('Audit-Pack');
    expect(exportArtLabel('management-report')).toContain('Management-Report');
    expect(exportArtLabel('readiness')).toContain('Readiness');
    expect(exportArtBeschreibung('audit-pack')).toContain('Ed25519');
  });
});

describe('exportErgebnisText', () => {
  it('zeigt den relativen Ablageort ohne absoluten Pfad', () => {
    const result: ExportResult = {
      kind: 'management-report',
      rawIncluded: false,
      fingerprint: null,
      location: 'default/2026-07-06/sess/export/management-report.html',
      artifacts: [],
      hinweis: 'ok',
    };
    const text = exportErgebnisText(result);
    expect(text).toContain('default/2026-07-06');
    expect(text.startsWith('/')).toBe(false);
    expect(text).not.toContain('(inkl. Rohdaten-Tresor)');
  });

  it('weist den Rohdaten-Einschluss aus', () => {
    const result: ExportResult = {
      kind: 'audit-pack',
      rawIncluded: true,
      fingerprint: 'ab:cd',
      location: 'default/2026-07-06/sess/export/pack.zip',
      artifacts: [],
      hinweis: 'ok',
    };
    expect(exportErgebnisText(result)).toContain('(inkl. Rohdaten-Tresor)');
  });
});
