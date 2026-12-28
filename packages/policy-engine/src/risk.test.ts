import { describe, expect, it } from 'vitest';

import { buildContext } from './context.js';
import { computeRisk, levelFromScore, ruleWeight } from './risk.js';
import type { MatchedRule } from './rules.js';
import type { PolicyInput } from './types.js';

const WS = '/home/user/projekt';

function ctxFor(command: string): ReturnType<typeof buildContext> {
  const input: PolicyInput = { tool_name: 'Bash', command, workspace_root: WS, cwd: WS };
  return buildContext(input);
}

function rule(
  aktion: MatchedRule['aktion'],
  kategorie: MatchedRule['kategorie'],
  id = `${aktion}-${kategorie}`,
): MatchedRule {
  return { id, aktion, kategorie, beschreibung: 'test', risk_signal: `signal-${id}` };
}

describe('ruleWeight: Mapping-Tabelle', () => {
  it('block-Gewichte', () => {
    expect(ruleWeight('block', 'destruktiv')).toBe(9);
    expect(ruleWeight('block', 'geheimnis-output')).toBe(9);
    expect(ruleWeight('block', 'workspace')).toBe(9);
    expect(ruleWeight('block', 'vcs')).toBe(8);
  });
  it('ask-Gewichte', () => {
    expect(ruleWeight('ask', 'datenbank')).toBe(5);
    expect(ruleWeight('ask', 'geheimnis-pfad')).toBe(5);
    expect(ruleWeight('ask', 'produktion')).toBe(5);
    expect(ruleWeight('ask', 'netzwerk')).toBe(4);
    expect(ruleWeight('ask', 'vcs')).toBe(4);
  });
  it('flag-Gewichte', () => {
    expect(ruleWeight('flag', 'mcp')).toBe(7);
    expect(ruleWeight('flag', 'sensibler-code')).toBe(6);
    expect(ruleWeight('flag', 'ausgabe')).toBe(4);
    expect(ruleWeight('flag', 'umgehung')).toBe(4);
  });
});

describe('levelFromScore: Schwellen', () => {
  it('bildet Scores auf Stufen ab', () => {
    expect(levelFromScore(0)).toBe('none');
    expect(levelFromScore(1)).toBe('low');
    expect(levelFromScore(3)).toBe('low');
    expect(levelFromScore(4)).toBe('medium');
    expect(levelFromScore(5)).toBe('medium');
    expect(levelFromScore(6)).toBe('high');
    expect(levelFromScore(8)).toBe('high');
    expect(levelFromScore(9)).toBe('critical');
    expect(levelFromScore(10)).toBe('critical');
  });
});

describe('computeRisk', () => {
  const ctx = ctxFor('ls');

  it('leere Trefferliste → none', () => {
    expect(computeRisk([], ctx)).toEqual({ score: 0, level: 'none', signals: [] });
  });

  it('einzelne block-Regel (destruktiv) → critical', () => {
    const r = computeRisk([rule('block', 'destruktiv')], ctx);
    expect(r.score).toBe(9);
    expect(r.level).toBe('critical');
  });

  it('einzelne ask-Regel (netzwerk) → medium', () => {
    const r = computeRisk([rule('ask', 'netzwerk')], ctx);
    expect(r.score).toBe(4);
    expect(r.level).toBe('medium');
  });

  it('Kombinationszuschlag bei mehreren Regeln (+ multiple-rules-Signal)', () => {
    const r = computeRisk([rule('block', 'destruktiv'), rule('ask', 'netzwerk')], ctx);
    expect(r.score).toBe(10); // 9 + 1 (kombi)
    expect(r.level).toBe('critical');
    expect(r.signals).toContain('multiple-rules:2');
  });

  it('Umgehungszuschlag + Signal, wenn der Classifier suspicious meldet', () => {
    const suspCtx = ctxFor('eval "echo x"');
    const r = computeRisk([rule('flag', 'umgehung')], suspCtx);
    expect(r.score).toBe(5); // 4 + 1 (umgehung)
    expect(r.signals).toContain('command-obfuscation');
  });

  it('begrenzt den Score auf 10', () => {
    const r = computeRisk(
      [
        rule('block', 'destruktiv', 'a'),
        rule('block', 'workspace', 'b'),
        rule('block', 'geheimnis-output', 'c'),
      ],
      ctxFor('eval x'),
    );
    expect(r.score).toBeLessThanOrEqual(10);
  });
});
