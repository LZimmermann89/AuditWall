import { describe, expect, it } from 'vitest';

import { computeAiderConfigHash, extractAuditWallAiderEntries } from './config-hash.js';
import { buildAiderBlock } from './hooks-installer.js';

/** Baut einen `.aider.conf.yml`-Text mit Fremdinhalt + verwaltetem Block. */
function configText(analyticsLogPath: string, llmHistoryPath?: string): string {
  const block = buildAiderBlock(
    llmHistoryPath !== undefined ? { analyticsLogPath, llmHistoryPath } : { analyticsLogPath },
  );
  return ['model: gpt-4o', 'auto-commits: true', '', ...block, ''].join('\n');
}

describe('extractAuditWallAiderEntries', () => {
  it('extrahiert nur die verwalteten Keys AUS dem Block (Fremdes bleibt außen vor)', () => {
    const entries = extractAuditWallAiderEntries(
      configText('/repo/.auditwall/a.jsonl', '/repo/.auditwall/llm.history'),
    );
    expect(entries.map((e) => e.key).sort()).toEqual([
      'analytics',
      'analytics-log',
      'llm-history-file',
    ]);
    // `model`/`auto-commits` (außerhalb des Blocks) sind NICHT enthalten.
    expect(entries.some((e) => e.key === 'model')).toBe(false);
  });

  it('liefert eine leere Liste ohne Block / für Nicht-Strings', () => {
    expect(extractAuditWallAiderEntries('model: gpt-4o\n')).toEqual([]);
    expect(extractAuditWallAiderEntries(null)).toEqual([]);
    expect(extractAuditWallAiderEntries(42)).toEqual([]);
  });
});

describe('computeAiderConfigHash', () => {
  it('liefert einen sha256:-Hash', () => {
    expect(computeAiderConfigHash(configText('/repo/a.jsonl'))).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it('ist stabil gegenüber Fremdinhalt außerhalb des Blocks', () => {
    const a = computeAiderConfigHash(configText('/repo/a.jsonl', '/repo/llm.history'));
    const withMoreForeign = [
      'model: claude-3-5',
      'dark-mode: true',
      '',
      ...buildAiderBlock({
        analyticsLogPath: '/repo/a.jsonl',
        llmHistoryPath: '/repo/llm.history',
      }),
    ].join('\n');
    expect(computeAiderConfigHash(withMoreForeign)).toBe(a);
  });

  it('unterscheidet sich bei anderer verwalteter Konfiguration', () => {
    const a = computeAiderConfigHash(configText('/repo/a.jsonl'));
    const b = computeAiderConfigHash(configText('/repo/anders.jsonl'));
    expect(a).not.toBe(b);
  });

  it('trennt den Hashraum von Codex/Claude (kind:"aider") und ist für leere Config definiert', () => {
    const leer = computeAiderConfigHash('model: gpt-4o\n');
    expect(leer).toMatch(/^sha256:[0-9a-f]{64}$/);
    // Zwei blocklose Konfigurationen ergeben denselben Wert (Determinismus).
    expect(computeAiderConfigHash('dark-mode: true\n')).toBe(leer);
  });
});
