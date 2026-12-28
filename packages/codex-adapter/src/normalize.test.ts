import { EVENT_TYPES } from '@auditwall/audit-store';
import { describe, expect, it } from 'vitest';

import { CODEX_HOOK_EVENTS } from './hooks-installer.js';
import {
  CODEX_EVENT_TO_TYPE,
  normalizeCodexEvent,
  type CodexNormalizeResult,
} from './normalize.js';

/** Baut eine realistische Codex-Hook-Payload mit gemeinsamen Feldern. */
function payload(
  hookEventName: string,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    session_id: 'codex-sess-1',
    cwd: '/home/dev/projekt',
    hook_event_name: hookEventName,
    ...extra,
  };
}

/** Verlangt ein Event-Resultat und liefert es (schlägt sonst den Test fehl). */
function asEvent(result: CodexNormalizeResult) {
  if (result.kind !== 'event') {
    throw new Error(`Erwartet: Event, erhalten: ignored (${result.reason})`);
  }
  return result.event;
}

describe('CODEX_EVENT_TO_TYPE', () => {
  it('bildet nur auf gültige Event-Typen des Schemas 0.1.0 ab', () => {
    for (const type of Object.values(CODEX_EVENT_TO_TYPE)) {
      expect(EVENT_TYPES).toContain(type);
    }
  });

  it('kennt jedes Ereignis, das der Installer einträgt, und kein weiteres', () => {
    expect(Object.keys(CODEX_EVENT_TO_TYPE).sort()).toEqual([...CODEX_HOOK_EVENTS].sort());
  });
});

describe('normalizeCodexEvent: gemeinsame Felder', () => {
  it('überträgt session_id, cwd und setzt agent.name = "codex"', () => {
    const event = asEvent(normalizeCodexEvent(payload('UserPromptSubmit', { prompt: 'Hallo' })));
    expect(event.session_id).toBe('codex-sess-1');
    expect(event.cwd).toBe('/home/dev/projekt');
    expect(event.agent.name).toBe('codex');
  });

  it('nutzt observedAt und agentVersion aus den Optionen', () => {
    const event = asEvent(
      normalizeCodexEvent(payload('SessionEnd'), {
        observedAt: '2026-07-16T10:00:00.000Z',
        agentVersion: '1.2.3',
      }),
    );
    expect(event.observed_at).toBe('2026-07-16T10:00:00.000Z');
    expect(event.agent.version).toBe('1.2.3');
  });

  it('setzt agent.version auf "unknown", wenn keine Version bekannt ist', () => {
    const event = asEvent(normalizeCodexEvent(payload('SessionEnd')));
    expect(event.agent.version).toBe('unknown');
  });

  it('übernimmt eine Codex-Version aus dem Payload-Feld codex_version', () => {
    const event = asEvent(normalizeCodexEvent(payload('SessionStart', { codex_version: '0.9.9' })));
    expect(event.agent.version).toBe('0.9.9');
  });

  it('akzeptiert den Discriminator-Alias »event« statt »hook_event_name«', () => {
    const event = asEvent(
      normalizeCodexEvent({ session_id: 's', cwd: '/c', event: 'SessionStart' }),
    );
    expect(event.event_type).toBe('session.start');
  });

  it('akzeptiert den Discriminator-Alias »event_name«', () => {
    const event = asEvent(
      normalizeCodexEvent({ session_id: 's', cwd: '/c', event_name: 'SessionEnd' }),
    );
    expect(event.event_type).toBe('session.end');
  });
});

describe('normalizeCodexEvent: Event-Mapping', () => {
  it('SessionStart → session.start (mit Modellkennung)', () => {
    const event = asEvent(normalizeCodexEvent(payload('SessionStart', { model: 'gpt-x' })));
    expect(event.event_type).toBe('session.start');
    expect(event.agent.model).toBe('gpt-x');
  });

  it('UserPromptSubmit → prompt.user mit prompt-Text', () => {
    const event = asEvent(normalizeCodexEvent(payload('UserPromptSubmit', { prompt: 'Bau X' })));
    expect(event.event_type).toBe('prompt.user');
    expect(event.prompt).toBe('Bau X');
  });

  it('UserPromptSubmit akzeptiert die Prompt-Aliasse user_prompt/message/text', () => {
    expect(
      asEvent(normalizeCodexEvent(payload('UserPromptSubmit', { user_prompt: 'a' }))).prompt,
    ).toBe('a');
    expect(asEvent(normalizeCodexEvent(payload('UserPromptSubmit', { message: 'b' }))).prompt).toBe(
      'b',
    );
    expect(asEvent(normalizeCodexEvent(payload('UserPromptSubmit', { text: 'c' }))).prompt).toBe(
      'c',
    );
  });

  it('PreToolUse → tool.pre mit Toolname und -eingabe', () => {
    const event = asEvent(
      normalizeCodexEvent(
        payload('PreToolUse', { tool_name: 'shell', tool_input: { command: 'ls -la' } }),
      ),
    );
    expect(event.event_type).toBe('tool.pre');
    expect(event.tool?.name).toBe('shell');
    expect(event.tool?.input).toEqual({ command: 'ls -la' });
  });

  it('PreToolUse akzeptiert die Aliasse tool (Name) und input/arguments (Eingabe)', () => {
    const viaInput = asEvent(
      normalizeCodexEvent(payload('PreToolUse', { tool: 'bash', input: { command: 'echo hi' } })),
    );
    expect(viaInput.tool?.name).toBe('bash');
    expect(viaInput.tool?.input).toEqual({ command: 'echo hi' });

    const viaArgs = asEvent(
      normalizeCodexEvent(
        payload('PreToolUse', { tool_name: 'apply_patch', arguments: { patch: 'X' } }),
      ),
    );
    expect(viaArgs.tool?.input).toEqual({ patch: 'X' });
  });

  it('PostToolUse → tool.post mit Antwort', () => {
    const event = asEvent(
      normalizeCodexEvent(
        payload('PostToolUse', { tool_name: 'shell', tool_output: { stdout: 'ok' } }),
      ),
    );
    expect(event.event_type).toBe('tool.post');
    expect(event.tool?.response).toEqual({ stdout: 'ok' });
  });

  it('PostToolUse → tool.error, wenn tool_succeeded === false', () => {
    const event = asEvent(
      normalizeCodexEvent(payload('PostToolUse', { tool_name: 'shell', tool_succeeded: false })),
    );
    expect(event.event_type).toBe('tool.error');
  });

  it('PostToolUse → tool.error, wenn success === false', () => {
    const event = asEvent(
      normalizeCodexEvent(payload('PostToolUse', { tool_name: 'shell', success: false })),
    );
    expect(event.event_type).toBe('tool.error');
  });

  it('PostToolUse → tool.error, wenn exit_code ≠ 0', () => {
    const event = asEvent(
      normalizeCodexEvent(payload('PostToolUse', { tool_name: 'shell', exit_code: 2 })),
    );
    expect(event.event_type).toBe('tool.error');
  });

  it('PostToolUse bleibt tool.post bei exit_code 0', () => {
    const event = asEvent(
      normalizeCodexEvent(payload('PostToolUse', { tool_name: 'shell', exit_code: 0 })),
    );
    expect(event.event_type).toBe('tool.post');
  });

  it('PostToolUse → tool.error, wenn exit_code ≠ 0 IM tool_response verschachtelt liegt', () => {
    // Ehrlichkeit: Codex meldet Erfolg/Misserfolg (auch) verschachtelt im
    // Response-Objekt — genau die Form der projekteigenen E2E-Fixture.
    const event = asEvent(
      normalizeCodexEvent(
        payload('PostToolUse', {
          tool_name: 'shell',
          tool_input: { command: 'npm test' },
          tool_response: { exit_code: 1, stderr: 'boom' },
        }),
      ),
    );
    expect(event.event_type).toBe('tool.error');
  });

  it('PostToolUse → tool.error, wenn success === false IM tool_response verschachtelt liegt', () => {
    const event = asEvent(
      normalizeCodexEvent(
        payload('PostToolUse', { tool_name: 'shell', tool_response: { success: false } }),
      ),
    );
    expect(event.event_type).toBe('tool.error');
  });

  it('PostToolUse → tool.error, wenn tool_succeeded === false in einem Response-Alias liegt', () => {
    const event = asEvent(
      normalizeCodexEvent(
        payload('PostToolUse', { tool_name: 'shell', result: { tool_succeeded: false } }),
      ),
    );
    expect(event.event_type).toBe('tool.error');
  });

  it('PostToolUse bleibt tool.post bei verschachteltem exit_code 0 / success true', () => {
    expect(
      asEvent(
        normalizeCodexEvent(
          payload('PostToolUse', { tool_name: 'shell', tool_response: { exit_code: 0 } }),
        ),
      ).event_type,
    ).toBe('tool.post');
    expect(
      asEvent(
        normalizeCodexEvent(
          payload('PostToolUse', { tool_name: 'shell', tool_response: { success: true } }),
        ),
      ).event_type,
    ).toBe('tool.post');
  });

  it('SessionEnd → session.end', () => {
    const event = asEvent(normalizeCodexEvent(payload('SessionEnd')));
    expect(event.event_type).toBe('session.end');
  });

  it('übernimmt die Aufrufkennung, sonst bleibt das Feld weg', () => {
    const mit = { tool_name: 'Bash', tool_use_id: 'call_AbC12345' };
    expect(asEvent(normalizeCodexEvent(payload('PreToolUse', mit))).tool?.use_id).toBe(
      'call_AbC12345',
    );
    const leer = { tool_name: 'Bash', tool_use_id: ' ' };
    expect(asEvent(normalizeCodexEvent(payload('PostToolUse', leer))).tool).toEqual({
      name: 'Bash',
    });
  });

  it('PermissionRequest → approval.requested mit dem angefragten Aufruf', () => {
    const event = asEvent(
      normalizeCodexEvent(
        payload('PermissionRequest', { tool_name: 'Bash', tool_input: { command: 'git push' } }),
      ),
    );
    expect(event.event_type).toBe('approval.requested');
    expect(event.tool).toEqual({ name: 'Bash', input: { command: 'git push' } });
  });

  it('Stop → assistant.message mit der letzten sichtbaren Antwort', () => {
    const event = asEvent(
      normalizeCodexEvent(payload('Stop', { last_assistant_message: 'Fertig.' })),
    );
    expect(event.event_type).toBe('assistant.message');
    expect(event.message).toBe('Fertig.');
  });

  it('Stop ohne Antwort und ohne Mitschrift erfindet keinen Text', () => {
    const event = asEvent(
      normalizeCodexEvent(payload('Stop', { last_assistant_message: null, transcript_path: null })),
    );
    expect(event.event_type).toBe('assistant.message');
    expect(event.message).toBeUndefined();
    expect(event.transcript_path).toBeUndefined();
  });

  it.each([
    ['SubagentStart', 'subagent.start'],
    ['SubagentStop', 'subagent.stop'],
  ])('%s → %s, ohne die Antwort des Subagenten als Antwort zu führen', (name, typ) => {
    const event = asEvent(normalizeCodexEvent(payload(name, { last_assistant_message: 'x' })));
    expect(event.event_type).toBe(typ);
    expect(event.message).toBeUndefined();
  });

  it.each([
    ['MCP-Fehler', 'mcp__x__y', { content: [], isError: true }, 'tool.error'],
    ['MCP ohne Fehler', 'mcp__x__y', { content: [], isError: false }, 'tool.post'],
    ['Patch gescheitert', 'apply_patch', 'Exit code: 1\nWall time: 0 seconds', 'tool.error'],
    ['Patch gelungen', 'apply_patch', 'Exit code: 0\nWall time: 0 seconds', 'tool.post'],
    // Bei Shell-Befehlen ist der Text die Ausgabe des Befehls, kein Bericht von Codex.
    ['Ausgabe eines Befehls', 'Bash', 'Exit code: 1', 'tool.post'],
  ])('PostToolUse, %s: %s → %s', (_, name, antwort, typ) => {
    const event = asEvent(
      normalizeCodexEvent(payload('PostToolUse', { tool_name: name, tool_response: antwort })),
    );
    expect(event.event_type).toBe(typ);
  });
});

describe('normalizeCodexEvent: ehrliche Leerfelder / kein Erfinden', () => {
  it('lässt tool weg, wenn kein sauberer Toolname vorliegt', () => {
    const event = asEvent(normalizeCodexEvent(payload('PreToolUse', { tool_input: { a: 1 } })));
    expect(event.tool).toBeUndefined();
  });

  it('lässt tool weg bei leerem Toolnamen (nicht geraten)', () => {
    const event = asEvent(normalizeCodexEvent(payload('PreToolUse', { tool_name: '   ' })));
    expect(event.tool).toBeUndefined();
  });

  it('setzt prompt NUR bei prompt.user (nicht bei anderen Events)', () => {
    const event = asEvent(
      normalizeCodexEvent(payload('PreToolUse', { tool_name: 'shell', prompt: 'X' })),
    );
    expect(event.prompt).toBeUndefined();
  });

  it('lässt model weg, wenn keins geliefert wird (statt es zu erfinden)', () => {
    const event = asEvent(normalizeCodexEvent(payload('SessionStart')));
    expect(event.agent.model).toBeUndefined();
  });

  it('übernimmt einen mitgelieferten Git-Block best effort', () => {
    const event = asEvent(
      normalizeCodexEvent(payload('PostToolUse', { tool_name: 'shell', git: { branch: 'main' } })),
    );
    expect(event.git).toEqual({ branch: 'main' });
  });
});

describe('normalizeCodexEvent: Ignorieren statt Absturz', () => {
  it('ignoriert nicht abgebildete Codex-Events (z. B. Notification)', () => {
    const result = normalizeCodexEvent(payload('Notification'));
    expect(result.kind).toBe('ignored');
    if (result.kind === 'ignored') {
      expect(result.codexEvent).toBe('Notification');
      expect(result.reason).toMatch(/nicht abgebildet/);
    }
  });

  it('ignoriert unbekannte/neue Event-Namen', () => {
    expect(normalizeCodexEvent(payload('BrandNeuesEvent')).kind).toBe('ignored');
  });

  it('ignoriert eine Payload ohne erkennbaren Event-Namen', () => {
    const result = normalizeCodexEvent({ session_id: 's', cwd: '/c' });
    expect(result.kind).toBe('ignored');
  });

  it('ignoriert eine nicht-objekt-Payload, ohne zu werfen', () => {
    expect(normalizeCodexEvent('kein objekt').kind).toBe('ignored');
    expect(normalizeCodexEvent(null).kind).toBe('ignored');
    expect(normalizeCodexEvent(42).kind).toBe('ignored');
  });
});

describe('Anlass eines Sitzungsbeginns', () => {
  it.each(['startup', 'resume', 'clear', 'compact', 'fork'])('übernimmt „%s“', (source) => {
    expect(asEvent(normalizeCodexEvent(payload('SessionStart', { source }))).start_source).toBe(
      source,
    );
  });

  it('übernimmt nichts Unbekanntes und nichts bei anderen Ereignissen', () => {
    expect(
      asEvent(normalizeCodexEvent(payload('SessionStart', { source: 'neu' }))),
    ).not.toHaveProperty('start_source');
    expect(
      asEvent(normalizeCodexEvent(payload('SessionEnd', { source: 'resume' }))),
    ).not.toHaveProperty('start_source');
  });
});
