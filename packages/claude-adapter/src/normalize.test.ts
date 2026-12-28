import { EVENT_TYPES } from '@auditwall/audit-store';
import { applyRedactionMode } from '@auditwall/redactor';
import { describe, expect, it } from 'vitest';

import { CLAUDE_EVENT_TO_TYPE, normalizeClaudeEvent, type NormalizeResult } from './normalize.js';

/** Baut eine realistische Claude-Hook-Payload mit gemeinsamen Feldern. */
function payload(
  hookEventName: string,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    session_id: 'sess-abc123',
    prompt_id: 'turn-uuid-1',
    transcript_path: '/home/dev/.claude/transcripts/sess-abc123.jsonl',
    cwd: '/home/dev/projekt',
    permission_mode: 'default',
    hook_event_name: hookEventName,
    ...extra,
  };
}

/** Verlangt ein Event-Resultat und liefert es (schlägt sonst den Test fehl). */
function asEvent(result: NormalizeResult) {
  if (result.kind !== 'event') {
    throw new Error(`Erwartet: Event, erhalten: ignored (${result.reason})`);
  }
  return result.event;
}

describe('CLAUDE_EVENT_TO_TYPE', () => {
  it('bildet nur auf gültige Event-Typen des Schemas 0.1.0 ab', () => {
    for (const type of Object.values(CLAUDE_EVENT_TO_TYPE)) {
      expect(EVENT_TYPES).toContain(type);
    }
  });
});

describe('normalizeClaudeEvent: gemeinsame Felder', () => {
  it('überträgt session_id, prompt_id→turn_id, transcript_path, cwd', () => {
    const event = asEvent(normalizeClaudeEvent(payload('UserPromptSubmit', { prompt: 'Hallo' })));
    expect(event.session_id).toBe('sess-abc123');
    expect(event.turn_id).toBe('turn-uuid-1');
    expect(event.transcript_path).toBe('/home/dev/.claude/transcripts/sess-abc123.jsonl');
    expect(event.cwd).toBe('/home/dev/projekt');
    expect(event.agent.name).toBe('claude-code');
  });

  it('nutzt observedAt und agentVersion aus den Optionen', () => {
    const event = asEvent(
      normalizeClaudeEvent(payload('SessionEnd'), {
        observedAt: '2026-07-06T10:00:00.000Z',
        agentVersion: '2.1.200',
      }),
    );
    expect(event.observed_at).toBe('2026-07-06T10:00:00.000Z');
    expect(event.agent.version).toBe('2.1.200');
  });

  it('setzt agent.version auf "unknown", wenn keine Version bekannt ist', () => {
    const event = asEvent(normalizeClaudeEvent(payload('SessionEnd')));
    expect(event.agent.version).toBe('unknown');
    expect(event.agent.model).toBeUndefined();
  });
});

describe('normalizeClaudeEvent: Lebenszyklus', () => {
  it('SessionStart → session.start inkl. Modellkennung', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('SessionStart', { source: 'startup', model: 'claude-sonnet-5' }),
      ),
    );
    expect(event.event_type).toBe('session.start');
    expect(event.agent.model).toBe('claude-sonnet-5');
  });

  it('SessionEnd → session.end', () => {
    const event = asEvent(normalizeClaudeEvent(payload('SessionEnd', { reason: 'user_exit' })));
    expect(event.event_type).toBe('session.end');
  });

  it('Stop → assistant.message aus last_assistant_message (nicht session.end)', () => {
    const event = asEvent(
      normalizeClaudeEvent(payload('Stop', { last_assistant_message: 'Fertig: 12 Tests grün.' })),
    );
    expect(event.event_type).toBe('assistant.message');
    expect(event.message).toBe('Fertig: 12 Tests grün.');
  });
});

describe('normalizeClaudeEvent: Prompt und Assistant-Antwort', () => {
  it('UserPromptSubmit → prompt.user mit Wire-Schlüssel prompt', () => {
    const event = asEvent(
      normalizeClaudeEvent(payload('UserPromptSubmit', { prompt: 'Baue mir einen Login.' })),
    );
    expect(event.event_type).toBe('prompt.user');
    expect(event.prompt).toBe('Baue mir einen Login.');
    expect(event.message).toBeUndefined();
  });

  it('MessageDisplay → assistant.message aus message-String', () => {
    const event = asEvent(
      normalizeClaudeEvent(payload('MessageDisplay', { message: 'Ich habe die Datei geändert.' })),
    );
    expect(event.event_type).toBe('assistant.message');
    expect(event.message).toBe('Ich habe die Datei geändert.');
    expect(event.prompt).toBeUndefined();
  });

  it('MessageDisplay → assistant.message aus content-Array (Text-Blöcke)', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('MessageDisplay', {
          content: [
            { type: 'text', text: 'Teil 1. ' },
            { type: 'text', text: 'Teil 2.' },
          ],
        }),
      ),
    );
    expect(event.message).toBe('Teil 1. Teil 2.');
  });

  it('MessageDisplay → assistant.message aus message-Objekt {text}', () => {
    const event = asEvent(
      normalizeClaudeEvent(payload('MessageDisplay', { message: { text: 'Objekt-Text' } })),
    );
    expect(event.message).toBe('Objekt-Text');
  });

  it('ein prompt-Feld auf einem Nicht-Prompt-Event wird nicht übernommen', () => {
    const event = asEvent(
      normalizeClaudeEvent(payload('SessionEnd', { prompt: 'ignoriere mich' })),
    );
    expect(event.prompt).toBeUndefined();
  });
});

describe('normalizeClaudeEvent: Tool-Events', () => {
  it('PreToolUse → tool.pre mit Tool-Block', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('PreToolUse', {
          tool_name: 'Bash',
          tool_input: { command: 'npm test', description: 'Tests ausführen' },
        }),
      ),
    );
    expect(event.event_type).toBe('tool.pre');
    expect(event.tool).toEqual({
      name: 'Bash',
      input: { command: 'npm test', description: 'Tests ausführen' },
    });
    expect(event.tool?.response).toBeUndefined();
  });

  it('PostToolUse (Erfolg) → tool.post mit Antwort', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('PostToolUse', {
          tool_name: 'Bash',
          tool_input: { command: 'npm test' },
          tool_response: { exit_code: 0, stdout: '12 passed' },
          tool_succeeded: true,
        }),
      ),
    );
    expect(event.event_type).toBe('tool.post');
    expect(event.tool?.response).toEqual({ exit_code: 0, stdout: '12 passed' });
  });

  it('PostToolUse mit tool_succeeded=false → tool.error', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('PostToolUse', {
          tool_name: 'Bash',
          tool_input: { command: 'npm test' },
          tool_response: { exit_code: 1 },
          tool_succeeded: false,
        }),
      ),
    );
    expect(event.event_type).toBe('tool.error');
  });

  it('PostToolUseFailure → tool.error', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('PostToolUseFailure', {
          tool_name: 'Edit',
          tool_input: { file_path: '/x' },
          tool_response: 'Datei nicht gefunden',
        }),
      ),
    );
    expect(event.event_type).toBe('tool.error');
    expect(event.tool?.name).toBe('Edit');
  });

  it('überträgt duration_ms, wenn vorhanden', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('PostToolUse', { tool_name: 'Bash', tool_input: {}, duration_ms: 4821 }),
      ),
    );
    expect(event.duration_ms).toBe(4821);
  });

  it('ein tool.pre ohne tool_name lässt den Tool-Block weg (kein Absturz)', () => {
    const event = asEvent(normalizeClaudeEvent(payload('PreToolUse', {})));
    expect(event.event_type).toBe('tool.pre');
    expect(event.tool).toBeUndefined();
  });
});

/**
 * MCP-Erfassung verifizieren.
 *
 * Ein MCP-Server-Tool erscheint in den Claude-Code-Hooks als ganz normales
 * Tool-Event; der Toolname trägt lediglich das dokumentierte MCP-Namensschema
 * `mcp__<serverName>__<toolName>` (Anthropic, Claude Code MCP-Doku:
 * https://docs.claude.com/en/docs/claude-code/mcp — „Tools are named
 * mcp__<serverName>__<toolName>"; dasselbe Schema zeigt diese Umgebung, z. B.
 * `mcp__claude_ai_Supabase__execute_sql`). `buildTool` liest `tool_name`
 * namens-agnostisch, also wird ein MCP-Aufruf identisch zu Bash/Edit als
 * Tool-Event mit Name + Argumenten normalisiert.
 *
 * Dieser Block belegt beide Hälften der Kette:
 *  (a) Normalisierung — MCP-Name + Argumente (`tool_input`) landen im Tool-Block.
 *  (b) Redaktion — ein Secret im `tool_input` wird durch GENAU den
 *      Redaktionsschritt der Ingest-Pipeline (`applyRedactionMode(bundle,
 *      'standard')`, Modus 2 = Default; siehe packages/cli/src/ingest-core.ts,
 *      Aufruf von `applyRedactionMode` beim Redigieren des Content-Bundles)
 *      unkenntlich gemacht, BEVOR es in events.jsonl / raw-vault geschrieben
 *      würde. Der Normalizer selbst redigiert NICHT (siehe seine
 *      Kopf-Doku) — die Redaktion ist die geteilte, nachgelagerte Stufe.
 */
describe('normalizeClaudeEvent: MCP-Tool-Erfassung', () => {
  // Realistischer, aber SYNTHETISCHER GitHub-PAT (36 Zeichen nach `ghp_`),
  // passend zum Muster `github-token` (gh[pousr]_[A-Za-z0-9]{20,}).
  const githubPat = 'ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';

  /** Repräsentative PreToolUse-Payload eines MCP-Aufrufs mit Secret im tool_input. */
  function mcpPreToolUse(): Record<string, unknown> {
    return payload('PreToolUse', {
      tool_name: 'mcp__github__create_issue',
      tool_input: {
        owner: 'acme',
        repo: 'widgets',
        title: 'CI schlägt fehl',
        // Secret mitten im Freitext-Argument (typischer Leak-Fall).
        body: `Der Deploy-Token lautet ${githubPat}: bitte rotieren.`,
      },
    });
  }

  it('(a) normalisiert einen MCP-Tool-Aufruf als Tool-Event mit Name + Argumenten', () => {
    const event = asEvent(normalizeClaudeEvent(mcpPreToolUse()));

    expect(event.event_type).toBe('tool.pre');
    expect(event.tool?.name).toBe('mcp__github__create_issue');
    // MCP-Namensschema erkennbar erfasst (Server + Tool), nicht heuristisch.
    expect(event.tool?.name.startsWith('mcp__')).toBe(true);
    // Argumente werden vollständig und wortgetreu durchgereicht (der Normalizer
    // redigiert NICHT — das ist Aufgabe der nachgelagerten Redaktion).
    expect(event.tool?.input).toEqual({
      owner: 'acme',
      repo: 'widgets',
      title: 'CI schlägt fehl',
      body: `Der Deploy-Token lautet ${githubPat}: bitte rotieren.`,
    });
  });

  it('(b) redigiert das Secret im tool_input, BEVOR es gespeichert würde', () => {
    const event = asEvent(normalizeClaudeEvent(mcpPreToolUse()));

    // Vorbedingung: das Roh-Event trägt das Secret noch im Klartext.
    expect(JSON.stringify(event.tool?.input)).toContain(githubPat);

    // EXAKT der Redaktionsschritt der Ingest-Pipeline (ingest-core.ts baut aus
    // dem Tool-Block ein { tool_input, tool_response }-Bundle und ruft
    // applyRedactionMode im Default-Modus 2 = 'standard' auf).
    const bundle = {
      tool_input: event.tool?.input ?? {},
      tool_response: event.tool?.response ?? {},
    };
    const { redacted, findings } = applyRedactionMode(bundle, 'standard');
    const serialized = JSON.stringify(redacted);

    // Das Secret ist nirgends mehr im (zu speichernden) redigierten Inhalt.
    expect(serialized).not.toContain(githubPat);
    // Es wurde durch den Muster-Platzhalter ersetzt.
    expect(serialized).toContain('[REDACTED:github-token]');
    // Ein passender Fund ist protokolliert — an der richtigen Fundstelle …
    const fund = findings.find((f) => f.pattern_id === 'github-token');
    expect(fund).toBeDefined();
    expect(fund?.location).toContain('$.tool_input.body');
    // … und die Funde selbst enthalten NIEMALS den Rohwert.
    expect(JSON.stringify(findings)).not.toContain(githubPat);
  });
});

describe('normalizeClaudeEvent: Freigaben', () => {
  it('PermissionRequest → approval.requested: eine Bitte, noch keine Antwort', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('PermissionRequest', {
          tool_name: 'Bash',
          tool_input: { command: 'git push' },
          permission_suggestions: [{ type: 'addRules' }],
        }),
      ),
    );
    expect(event.event_type).toBe('approval.requested');
    expect(event.tool?.name).toBe('Bash');
    expect(event.tool?.use_id).toBeUndefined();
  });

  it('PermissionDenied → approval.blocked mit Kennung und Begründung', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('PermissionDenied', {
          tool_name: 'Bash',
          tool_input: { command: 'x' },
          tool_use_id: 'toolu_01A',
          reason: 'zu riskant',
        }),
      ),
    );
    expect(event.event_type).toBe('approval.blocked');
    expect(event.tool?.use_id).toBe('toolu_01A');
    expect(JSON.stringify(event.tool?.response)).toContain('zu riskant');
  });

  it('übernimmt Kennung und Fehlermeldung eines gescheiterten Aufrufs', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('PostToolUseFailure', {
          tool_name: 'Bash',
          tool_input: { command: 'npm test' },
          tool_use_id: 'toolu_01B',
          error: 'Exit code 1',
        }),
      ),
    );
    expect(event.event_type).toBe('tool.error');
    expect(event.tool?.use_id).toBe('toolu_01B');
    expect(JSON.stringify(event.tool?.response)).toContain('Exit code 1');
  });
});

describe('normalizeClaudeEvent: Subagenten und Aufgaben', () => {
  it('SubagentStart → subagent.start', () => {
    const event = asEvent(
      normalizeClaudeEvent(payload('SubagentStart', { agent_type: 'code-reviewer' })),
    );
    expect(event.event_type).toBe('subagent.start');
  });

  it('SubagentStop → subagent.stop', () => {
    const event = asEvent(
      normalizeClaudeEvent(payload('SubagentStop', { last_assistant_message: 'Ergebnis' })),
    );
    expect(event.event_type).toBe('subagent.stop');
  });

  it('TaskCreated → task.created', () => {
    const event = asEvent(normalizeClaudeEvent(payload('TaskCreated', { description: 'Plan A' })));
    expect(event.event_type).toBe('task.created');
  });

  it('TaskCompleted → task.completed', () => {
    const event = asEvent(normalizeClaudeEvent(payload('TaskCompleted', { status: 'done' })));
    expect(event.event_type).toBe('task.completed');
  });
});

describe('normalizeClaudeEvent: Git-Passthrough', () => {
  it('übernimmt einen mitgelieferten git-Block best effort', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('PostToolUse', {
          tool_name: 'Edit',
          tool_input: {},
          git: { repo_root: '/repo', branch: 'main', head_before: 'aaa', head_after: 'bbb' },
        }),
      ),
    );
    expect(event.git).toEqual({
      repo_root: '/repo',
      branch: 'main',
      head_before: 'aaa',
      head_after: 'bbb',
    });
  });
});

describe('normalizeClaudeEvent: Robustheit / Ignorieren', () => {
  it('ignoriert nicht abgebildete Events (PreCompact, FileChanged, …)', () => {
    for (const name of ['PreCompact', 'PostCompact', 'FileChanged', 'CwdChanged', 'Notification']) {
      const result = normalizeClaudeEvent(payload(name));
      expect(result.kind).toBe('ignored');
      expect(result.claudeEvent).toBe(name);
    }
  });

  it('ignoriert völlig unbekannte Event-Namen ohne Absturz', () => {
    const result = normalizeClaudeEvent(payload('BrandNeuesEventAusZukunft'));
    expect(result.kind).toBe('ignored');
  });

  it('ignoriert eine Nicht-Objekt-Payload, statt zu werfen', () => {
    for (const bad of [null, 42, 'text', [1, 2, 3], undefined]) {
      const result = normalizeClaudeEvent(bad);
      expect(result.kind).toBe('ignored');
    }
  });

  it('ignoriert eine Payload ohne hook_event_name', () => {
    const result = normalizeClaudeEvent({ session_id: 'x' });
    expect(result.kind).toBe('ignored');
  });

  it('verwirft unbekannte Zusatzfelder nicht (kein Fehler, Kernfelder korrekt)', () => {
    const event = asEvent(
      normalizeClaudeEvent(
        payload('SessionStart', {
          model: 'claude-opus-5',
          zukunftsfeld_das_es_noch_nicht_gibt: { tief: [1, 2, 3] },
        }),
      ),
    );
    expect(event.event_type).toBe('session.start');
    expect(event.agent.model).toBe('claude-opus-5');
  });
});

describe('Anlass eines Sitzungsbeginns', () => {
  it.each(['startup', 'resume', 'clear', 'compact', 'fork'])('übernimmt „%s“', (source) => {
    expect(asEvent(normalizeClaudeEvent(payload('SessionStart', { source }))).start_source).toBe(
      source,
    );
  });

  it('übernimmt nichts Unbekanntes und nichts bei anderen Ereignissen', () => {
    expect(
      asEvent(normalizeClaudeEvent(payload('SessionStart', { source: 'neu' }))),
    ).not.toHaveProperty('start_source');
    expect(
      asEvent(normalizeClaudeEvent(payload('SessionEnd', { source: 'resume' }))),
    ).not.toHaveProperty('start_source');
  });
});
