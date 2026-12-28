/**
 * Test-Fixtures für @auditwall/audit-store.
 * Nur für Tests gedacht — wird nicht über src/index.ts exportiert und ist von
 * der Coverage-Zählung ausgenommen (siehe vitest.config.ts).
 */

import type { AuditEvent, AuditEventInput } from '../schema.js';
import { newEventId } from '../ulid.js';

/** Gültige Event-Eingabe (ohne integrity) mit überschreibbaren Feldern. */
export function makeEventInput(overrides: Partial<AuditEventInput> = {}): AuditEventInput {
  return {
    schema_version: '0.1.0',
    event_id: newEventId(),
    event_type: 'tool.post',
    agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
    session: { session_id: 'abc123', cwd: '/tmp/projekt' },
    time: { observed_at: '2026-07-05T12:32:10.123Z', duration_ms: 42 },
    tool: {
      name: 'Bash',
      input_redacted: { command: 'npm test', description: 'Testlauf' },
      response_redacted: { exit_code: 0, stdout_preview: '12 tests passed' },
    },
    risk: { score: 1, level: 'low', signals: ['test-command'] },
    explanation: {
      summary: 'Die KI hat Tests ausgeführt, um den Zustand des Projekts zu prüfen.',
      basis: ['tool_input.command', 'exit_code'],
    },
    ...overrides,
  };
}

/** Gültiges vollständiges Event mit Dummy-Integrity (nur für Schema-/MD-Tests). */
export function makeEvent(overrides: Partial<AuditEvent> = {}): AuditEvent {
  const dummyHash = `sha256:${'a'.repeat(64)}`;
  return {
    ...makeEventInput(),
    integrity: { prev_event_hash: dummyHash, event_hash: dummyHash },
    ...overrides,
  };
}
