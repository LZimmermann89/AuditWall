import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  AiderConfigInstallerError,
  aiderBlockMarkers,
  buildAiderBlock,
  installAiderConfig,
  isAuditWallAiderInstalled,
  resolveAiderConfigPath,
  uninstallAiderConfig,
} from './hooks-installer.js';

const ANALYTICS_LOG = '/repo/.auditwall/aider-analytics.jsonl';
const LLM_HISTORY = '/repo/.auditwall/aider-llm.history';

let tmp: string;
let configPath: string;

beforeEach(() => {
  tmp = mkdtempSync(path.join(os.tmpdir(), 'auditwall-aider-'));
  configPath = path.join(tmp, '.aider.conf.yml');
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

function read(): string {
  return readFileSync(configPath, 'utf8');
}

describe('resolveAiderConfigPath', () => {
  it('User-Scope → <home>/.aider.conf.yml', () => {
    expect(resolveAiderConfigPath('user', { home: '/home/dev' })).toBe(
      path.join('/home/dev', '.aider.conf.yml'),
    );
  });

  it('Projekt-Scope → <cwd>/.aider.conf.yml', () => {
    expect(resolveAiderConfigPath('project', { cwd: '/repo' })).toBe(
      path.join('/repo', '.aider.conf.yml'),
    );
  });

  it('wirft, wenn das Basisverzeichnis fehlt', () => {
    expect(() => resolveAiderConfigPath('user', {})).toThrow(AiderConfigInstallerError);
    expect(() => resolveAiderConfigPath('project', {})).toThrow(AiderConfigInstallerError);
  });
});

describe('buildAiderBlock', () => {
  it('schreibt die belegten Config-Flags mit gequoteten Pfaden', () => {
    const block = buildAiderBlock({ analyticsLogPath: ANALYTICS_LOG, llmHistoryPath: LLM_HISTORY });
    expect(block).toContain(`analytics-log: ${JSON.stringify(ANALYTICS_LOG)}`);
    expect(block).toContain('analytics: false');
    expect(block).toContain(`llm-history-file: ${JSON.stringify(LLM_HISTORY)}`);
  });

  it('lässt llm-history-file weg, wenn kein Pfad angegeben ist', () => {
    const block = buildAiderBlock({ analyticsLogPath: ANALYTICS_LOG });
    expect(block.some((l) => l.startsWith('llm-history-file:'))).toBe(false);
  });

  it('quotet Pfade mit Leerzeichen gültig (YAML-Doppelquote)', () => {
    const block = buildAiderBlock({ analyticsLogPath: '/pfad mit space/a.jsonl' });
    expect(block).toContain('analytics-log: "/pfad mit space/a.jsonl"');
  });
});

describe('installAiderConfig: Neuanlage', () => {
  it('legt die Datei an und schreibt den markierten Block', () => {
    const result = installAiderConfig({
      configPath,
      analyticsLogPath: ANALYTICS_LOG,
      llmHistoryPath: LLM_HISTORY,
    });
    expect(result.created).toBe(true);
    expect(result.changed).toBe(true);
    expect(result.backupPath).toBeNull();
    const text = read();
    const { begin, end } = aiderBlockMarkers();
    expect(text).toContain(begin);
    expect(text).toContain(end);
    expect(text).toContain(`analytics-log: ${JSON.stringify(ANALYTICS_LOG)}`);
    expect(isAuditWallAiderInstalled(text)).toBe(true);
  });

  it('wirft ohne analytics-log-Pfad', () => {
    expect(() => installAiderConfig({ configPath, analyticsLogPath: '   ' })).toThrow(
      AiderConfigInstallerError,
    );
  });
});

describe('installAiderConfig: Merge, Idempotenz, Backup', () => {
  it('erhält fremde Zeilen/Keys und hängt den Block mit Leerzeile an', () => {
    writeFileSync(configPath, 'model: gpt-4o\nauto-commits: true\n', 'utf8');
    installAiderConfig({ configPath, analyticsLogPath: ANALYTICS_LOG });
    const text = read();
    expect(text).toContain('model: gpt-4o');
    expect(text).toContain('auto-commits: true');
    expect(text).toContain(aiderBlockMarkers().begin);
    // Leerzeile zwischen Fremdinhalt und Block.
    expect(text).toMatch(/auto-commits: true\n\n# >>> auditwall:aider BEGIN/);
  });

  it('ist idempotent: zweiter Aufruf ändert nichts (changed=false, kein Backup)', () => {
    installAiderConfig({
      configPath,
      analyticsLogPath: ANALYTICS_LOG,
      llmHistoryPath: LLM_HISTORY,
    });
    const first = read();
    const second = installAiderConfig({
      configPath,
      analyticsLogPath: ANALYTICS_LOG,
      llmHistoryPath: LLM_HISTORY,
    });
    expect(second.changed).toBe(false);
    expect(second.backupPath).toBeNull();
    expect(read()).toBe(first);
  });

  it('legt vor einer echten Änderung ein Backup an', () => {
    writeFileSync(configPath, 'model: gpt-4o\n', 'utf8');
    const result = installAiderConfig({ configPath, analyticsLogPath: ANALYTICS_LOG });
    expect(result.changed).toBe(true);
    expect(result.backupPath).not.toBeNull();
    expect(existsSync(result.backupPath as string)).toBe(true);
    expect(readFileSync(result.backupPath as string, 'utf8')).toBe('model: gpt-4o\n');
  });

  it('aktualisiert einen vorhandenen Block an SEINER Position (positions-stabil)', () => {
    installAiderConfig({ configPath, analyticsLogPath: '/alt/a.jsonl' });
    // Fremdinhalt hinter dem Block anfügen.
    writeFileSync(configPath, `${read()}model: gpt-4o\n`, 'utf8');
    const result = installAiderConfig({ configPath, analyticsLogPath: '/neu/a.jsonl' });
    expect(result.changed).toBe(true);
    const text = read();
    expect(text).toContain('analytics-log: "/neu/a.jsonl"');
    expect(text).not.toContain('/alt/a.jsonl');
    // Genau EIN Block (kein Duplikat), Fremdinhalt bleibt erhalten.
    expect(text.match(/BEGIN/g)?.length).toBe(1);
    expect(text).toContain('model: gpt-4o');
  });

  it('meldet fremde Vorkommen verwalteter Keys außerhalb des Blocks (conflictingKeys)', () => {
    writeFileSync(configPath, 'analytics-log: /user/eigene.jsonl\n', 'utf8');
    const result = installAiderConfig({ configPath, analyticsLogPath: ANALYTICS_LOG });
    expect(result.conflictingKeys).toContain('analytics-log');
    // Der fremde Key bleibt unangetastet erhalten (nicht überschrieben/gelöscht).
    expect(read()).toContain('analytics-log: /user/eigene.jsonl');
  });
});

describe('uninstallAiderConfig: rückstandsfrei', () => {
  it('entfernt exakt den Block inkl. der davorstehenden Leerzeile, Fremdinhalt bleibt', () => {
    writeFileSync(configPath, 'model: gpt-4o\n', 'utf8');
    installAiderConfig({
      configPath,
      analyticsLogPath: ANALYTICS_LOG,
      llmHistoryPath: LLM_HISTORY,
    });
    const result = uninstallAiderConfig({ configPath });
    expect(result.changed).toBe(true);
    expect(result.backupPath).not.toBeNull();
    const text = read();
    expect(text).toBe('model: gpt-4o\n');
    expect(isAuditWallAiderInstalled(text)).toBe(false);
  });

  it('macht install → uninstall vollständig rückstandsfrei (Ausgangszustand)', () => {
    const before = 'model: gpt-4o\nauto-commits: true\n';
    writeFileSync(configPath, before, 'utf8');
    installAiderConfig({ configPath, analyticsLogPath: ANALYTICS_LOG });
    uninstallAiderConfig({ configPath });
    expect(read()).toBe(before);
  });

  it('ist ein No-Op ohne Datei', () => {
    const result = uninstallAiderConfig({ configPath: path.join(tmp, 'fehlt.yml') });
    expect(result.existed).toBe(false);
    expect(result.changed).toBe(false);
  });

  it('ist ein No-Op, wenn kein Block vorhanden ist (Fremd-Config unangetastet)', () => {
    writeFileSync(configPath, 'model: gpt-4o\n', 'utf8');
    const result = uninstallAiderConfig({ configPath });
    expect(result.existed).toBe(true);
    expect(result.changed).toBe(false);
    expect(read()).toBe('model: gpt-4o\n');
  });
});

describe('isAuditWallAiderInstalled', () => {
  it('false für Nicht-Strings und Text ohne Block', () => {
    expect(isAuditWallAiderInstalled(null)).toBe(false);
    expect(isAuditWallAiderInstalled('model: gpt-4o\n')).toBe(false);
  });
});
