import { describe, expect, it } from 'vitest';

import {
  NORMAL_FLOW_OUTPUT,
  PRE_TOOL_USE_HOOK_EVENT_NAME,
  buildHookDecision,
  buildLegacyBlockDecision,
  renderHookDecision,
  serializeHookDecision,
} from './hook-output.js';

describe('buildHookDecision', () => {
  it('erzeugt das aktuelle hookSpecificOutput-Format für deny', () => {
    const output = buildHookDecision('deny', 'rm -rf / ist blockiert');
    expect(output).toEqual({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: 'rm -rf / ist blockiert',
      },
    });
  });

  it('nutzt den korrekten hookEventName-Konstantenwert', () => {
    const output = buildHookDecision('ask', 'git push braucht Freigabe');
    expect(output.hookSpecificOutput.hookEventName).toBe(PRE_TOOL_USE_HOOK_EVENT_NAME);
    expect(output.hookSpecificOutput.permissionDecision).toBe('ask');
  });
});

describe('renderHookDecision', () => {
  it('serialisiert eine Entscheidung als JSON, das Claude parsen kann', () => {
    const json = renderHookDecision(buildHookDecision('deny', 'Grund'));
    const parsed: unknown = JSON.parse(json);
    expect(parsed).toEqual({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: 'Grund',
      },
    });
  });

  it('liefert leere Ausgabe für null (Fail-open / normaler Fluss)', () => {
    expect(renderHookDecision(null)).toBe(NORMAL_FLOW_OUTPUT);
    expect(NORMAL_FLOW_OUTPUT).toBe('');
  });
});

describe('serializeHookDecision', () => {
  it('serialisiert allow/deny/ask', () => {
    for (const decision of ['allow', 'deny', 'ask'] as const) {
      const parsed: unknown = JSON.parse(serializeHookDecision(decision, 'Grund'));
      expect(
        (parsed as { hookSpecificOutput: { permissionDecision: string } }).hookSpecificOutput
          .permissionDecision,
      ).toBe(decision);
    }
  });

  it('liefert für "none" die leere Fail-open-Ausgabe (blockiert nie)', () => {
    expect(serializeHookDecision('none')).toBe('');
  });
});

describe('buildLegacyBlockDecision', () => {
  it('erzeugt das Legacy-Format {decision:"block", reason}', () => {
    expect(buildLegacyBlockDecision('zu gefährlich')).toEqual({
      decision: 'block',
      reason: 'zu gefährlich',
    });
  });
});
