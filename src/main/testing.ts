/**
 * Test-Hilfen für die App-Handler-Tests (nur von *.test.ts genutzt).
 *
 * Legt echte Audit-Sessions über die Bibliothek `@auditwall/audit-store` an,
 * damit die IPC-Handler gegen reale Daten geprüft werden können — ohne
 * Electron-Fenster.
 */

import {
  SessionStore,
  newEventId,
  type AuditEventInput,
  type NetworkSelftestResult,
} from '@auditwall/audit-store';

/** Baut eine gültige Event-Eingabe (ohne integrity) mit überschreibbaren Feldern. */
export function baueEventInput(overrides: Partial<AuditEventInput> = {}): AuditEventInput {
  return {
    schema_version: '0.1.0',
    event_id: newEventId(),
    event_type: 'tool.post',
    agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
    session: { session_id: 'abc123', cwd: '/tmp/projekt' },
    time: { observed_at: '2026-07-05T12:32:10.123Z', duration_ms: 42 },
    tool: {
      name: 'Bash',
      input_redacted: { command: 'npm test' },
      response_redacted: { exit_code: 0 },
    },
    risk: { score: 1, level: 'low', signals: ['test-command'] },
    explanation: {
      summary: 'Die KI hat Tests ausgeführt.',
      basis: ['tool_input.command', 'exit_code'],
    },
    ...overrides,
  };
}

/** Legt eine Session mit N Events unter `root` an und liefert den Session-Ordner. */
export function baueSession(
  root: string,
  options: {
    sessionId?: string;
    workspace?: string;
    anzahl?: number;
    finalisieren?: boolean;
    start?: AuditEventInput['start'];
    networkSelftest?: NetworkSelftestResult;
  } = {},
): string {
  const store = SessionStore.openSession({
    agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
    sessionId: options.sessionId ?? 'abc123',
    cwd: '/tmp/projekt',
    root,
    workspace: options.workspace ?? 'default',
    startedAt: new Date('2026-07-05T14:32:10Z'),
    networkSelftest: options.networkSelftest ?? null,
  });
  const sessionId = options.sessionId ?? 'abc123';
  const anzahl = options.anzahl ?? 3;
  for (let i = 0; i < anzahl; i += 1) {
    store.appendEvent(
      baueEventInput({
        event_id: newEventId(),
        event_type: i === 0 ? 'session.start' : 'tool.post',
        ...(i === 0 && options.start !== undefined ? { start: options.start } : {}),
        session: { session_id: sessionId, cwd: '/tmp/projekt' },
        time: { observed_at: `2026-07-05T14:32:${String(10 + i).padStart(2, '0')}Z` },
      }),
    );
  }
  if (options.finalisieren === true) {
    // Die Hash-Kette verlangt als Abschluss ein session.end-Event.
    store.appendEvent(
      baueEventInput({
        event_id: newEventId(),
        event_type: 'session.end',
        session: { session_id: sessionId, cwd: '/tmp/projekt' },
        time: { observed_at: '2026-07-05T14:40:00Z' },
      }),
    );
    store.finalizeSession({ endedAt: new Date('2026-07-05T14:40:00Z') });
  }
  return store.sessionDir;
}
