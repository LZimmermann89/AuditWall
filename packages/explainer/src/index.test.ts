import { describe, expect, it } from 'vitest';

import {
  EXPLANATION_SOURCES,
  SENSITIVE_PATH_MARKERS,
  TEMPLATES,
  explain,
  findTemplate,
  summarizeDiff,
  summarizeTestOutput,
} from './index.js';

describe('@auditwall/explainer: öffentliche API', () => {
  it('exportiert die Kernfunktionen', () => {
    expect(typeof explain).toBe('function');
    expect(typeof summarizeDiff).toBe('function');
    expect(typeof summarizeTestOutput).toBe('function');
    expect(typeof findTemplate).toBe('function');
    expect(Array.isArray(TEMPLATES)).toBe(true);
  });

  it('exportiert ausschließlich belegbare Erklärungsquellen', () => {
    expect(EXPLANATION_SOURCES).toEqual([
      'event_type',
      'tool_name',
      'tool_input.command',
      'tool_input.description',
      'file_paths',
      'exit_code',
      'stdout',
      'stderr',
      'diff',
      'duration_ms',
      'start.source',
      'start.continues',
    ]);
  });

  it('exportiert die sensiblen Pfad-Marker', () => {
    expect(SENSITIVE_PATH_MARKERS).toEqual(['auth', 'payment', 'security', 'infra', 'legal']);
  });

  it('liefert Erklärungen im Kontraktformat {summary, basis}', () => {
    const result = explain({ event_type: 'session.start' });
    expect(typeof result.summary).toBe('string');
    expect(Array.isArray(result.basis)).toBe(true);
  });
});
