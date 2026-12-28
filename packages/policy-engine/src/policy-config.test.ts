import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { evaluate } from './engine.js';
import {
  CONFIG_DIR_NAME,
  POLICY_FILE,
  loadPolicyConfig,
  loadResolvedPolicy,
  resolvePolicy,
} from './policy-config.js';
import { STANDARD_RULES } from './rules.js';
import type { PolicyInput } from './types.js';

const WS = '/home/user/projekt';
const bash = (command: string): PolicyInput => ({
  tool_name: 'Bash',
  command,
  workspace_root: WS,
  cwd: WS,
});

describe('resolvePolicy: Merge-Logik', () => {
  it('ergänzt weitere Werkzeuge mit der Regel aus docs/POLICY.md', () => {
    const { rules, warnings } = resolvePolicy({
      rules: [
        {
          id: 'infrastruktur-aendern',
          aktion: 'ask',
          kategorie: 'produktion',
          match: {
            command_regex: '\\b(terraform|tofu) (apply|destroy)\\b|\\bkubectl (apply|delete)\\b',
          },
        },
      ],
    });
    expect(warnings).toEqual([]);
    const aktion = (command: string): string => evaluate(bash(command), { rules }).aktion;
    expect(aktion('cd infra && terraform apply -auto-approve')).toBe('ask');
    expect(aktion('kubectl delete pod web-1')).toBe('ask');
    expect(aktion('terraform plan')).toBe('allow');
  });

  it('leere Konfiguration → alle Standardregeln', () => {
    const { rules, warnings } = resolvePolicy({});
    expect(rules).toHaveLength(STANDARD_RULES.length);
    expect(warnings).toEqual([]);
  });

  it('deaktiviert eine Standardregel', () => {
    const { rules } = resolvePolicy({ rules: [{ id: 'ask-git-push', enabled: false }] });
    expect(rules.map((r) => r.id)).not.toContain('ask-git-push');
    // git push wird ohne die Regel nicht mehr eskaliert:
    expect(evaluate(bash('git push origin main'), { rules }).aktion).toBe('allow');
  });

  it('passt die Aktion einer Standardregel an (ask → block)', () => {
    const { rules } = resolvePolicy({
      rules: [{ id: 'ask-network-command', aktion: 'block' }],
    });
    const geaendert = rules.find((r) => r.id === 'ask-network-command');
    expect(geaendert?.aktion).toBe('block');
    expect(evaluate(bash('curl https://x'), { rules }).aktion).toBe('block');
  });

  it('fügt eine benutzerdefinierte, musterbasierte Regel hinzu', () => {
    const { rules, warnings } = resolvePolicy({
      rules: [
        {
          id: 'no-foo-bar',
          aktion: 'block',
          beschreibung: 'Verbietet foo-bar',
          match: { command_regex: 'foo-?bar' },
        },
      ],
    });
    expect(warnings).toEqual([]);
    const d = evaluate(bash('run foo-bar now'), { rules });
    expect(d.matched_rules.map((r) => r.id)).toContain('no-foo-bar');
    expect(d.aktion).toBe('block');
  });

  it('benutzerdefinierte Regel nur mit tool_name greift für dieses Tool', () => {
    const { rules } = resolvePolicy({
      rules: [{ id: 'flag-alle-bash', match: { tool_name: 'Bash' } }],
    });
    expect(evaluate(bash('ls'), { rules }).matched_rules.map((r) => r.id)).toContain(
      'flag-alle-bash',
    );
    expect(
      evaluate(
        { tool_name: 'Read', file_paths: ['a.ts'], workspace_root: WS, cwd: WS },
        { rules },
      ).matched_rules.map((r) => r.id),
    ).not.toContain('flag-alle-bash');
  });

  it('meldet ungültige Regex als Warnung und überspringt die Regel', () => {
    const { rules, warnings } = resolvePolicy({
      rules: [{ id: 'kaputt', match: { command_regex: '(' } }],
    });
    expect(rules.map((r) => r.id)).not.toContain('kaputt');
    expect(warnings.join(' ')).toContain('kaputt');
  });

  it('meldet unbekannte ID ohne match-Block als Warnung', () => {
    const { rules, warnings } = resolvePolicy({ rules: [{ id: 'geist' }] });
    expect(rules.map((r) => r.id)).not.toContain('geist');
    expect(warnings.join(' ')).toContain('geist');
  });

  it('benutzerdefinierte Regel über path_regex und output_regex', () => {
    const { rules } = resolvePolicy({
      rules: [
        { id: 'no-secrets-dir', aktion: 'ask', match: { path_regex: 'secrets/' } },
        { id: 'no-panic', aktion: 'flag', match: { output_regex: 'PANIC' } },
      ],
    });
    const pfad = evaluate(
      { tool_name: 'Write', file_paths: ['secrets/prod.txt'], workspace_root: WS, cwd: WS },
      { rules },
    );
    expect(pfad.matched_rules.map((r) => r.id)).toContain('no-secrets-dir');

    const output = evaluate(
      {
        tool_name: 'Bash',
        command: 'run',
        tool_output: 'kernel PANIC',
        workspace_root: WS,
        cwd: WS,
      },
      { rules },
    );
    expect(output.matched_rules.map((r) => r.id)).toContain('no-panic');
  });

  it('überschreibt nur die Beschreibung einer Standardregel', () => {
    const { rules } = resolvePolicy({
      rules: [{ id: 'ask-git-push', beschreibung: 'Eigene Beschreibung.' }],
    });
    const regel = rules.find((r) => r.id === 'ask-git-push');
    expect(regel?.beschreibung).toBe('Eigene Beschreibung.');
    expect(regel?.aktion).toBe('ask'); // Aktion unverändert
  });
});

describe('loadPolicyConfig / loadResolvedPolicy: Datei', () => {
  let tmp = '';
  const policyDir = (): string => path.join(tmp, CONFIG_DIR_NAME);
  const policyFile = (): string => path.join(policyDir(), POLICY_FILE);

  beforeEach(() => {
    tmp = mkdtempSync(path.join(os.tmpdir(), 'pe-policy-'));
    mkdirSync(policyDir(), { recursive: true });
  });
  afterEach(() => {
    rmSync(tmp, { recursive: true, force: true });
  });

  it('fehlende Datei → leere Konfiguration', () => {
    rmSync(policyDir(), { recursive: true, force: true });
    expect(loadPolicyConfig(tmp)).toEqual({});
  });

  it('toleriert unbekannte Felder', () => {
    writeFileSync(
      policyFile(),
      JSON.stringify({
        schema_version: '0.1.0',
        unbekanntes_feld: 42,
        rules: [{ id: 'ask-git-push', enabled: false, extra: 'x' }],
      }),
    );
    const config = loadPolicyConfig(tmp);
    expect(config.rules?.[0]?.id).toBe('ask-git-push');
  });

  it('ungültiges JSON → Fehler mit deutscher Meldung', () => {
    writeFileSync(policyFile(), '{ kein json');
    expect(() => loadPolicyConfig(tmp)).toThrow(/kein gültiges JSON/);
  });

  it('schema-widriges JSON → Fehler mit deutscher Meldung', () => {
    writeFileSync(policyFile(), JSON.stringify({ rules: 'kein-array' }));
    expect(() => loadPolicyConfig(tmp)).toThrow(/ungültig/);
  });

  it('loadResolvedPolicy liest die Datei und merged', () => {
    writeFileSync(
      policyFile(),
      JSON.stringify({ rules: [{ id: 'ask-git-push', enabled: false }] }),
    );
    const { rules } = loadResolvedPolicy(tmp);
    expect(rules.map((r) => r.id)).not.toContain('ask-git-push');
  });
});
