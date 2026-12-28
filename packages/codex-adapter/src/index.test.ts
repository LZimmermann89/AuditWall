import { describe, expect, it } from 'vitest';

import {
  ADAPTER_AGENT,
  CODEX_AGENT_NAME,
  CODEX_EVENT_TO_TYPE,
  CODEX_HOOK_EVENTS,
  installCodexHooks,
  normalizeCodexEvent,
  resolveCodexHooksPath,
} from './index.js';

describe('@auditwall/codex-adapter', () => {
  it('exportiert die Agent-Kennung für Codex', () => {
    expect(ADAPTER_AGENT).toBe('codex');
    expect(CODEX_AGENT_NAME).toBe('codex');
  });

  it('re-exportiert Normalizer, Installer und Mapping über den Paket-Einstieg', () => {
    expect(typeof normalizeCodexEvent).toBe('function');
    expect(typeof installCodexHooks).toBe('function');
    expect(typeof resolveCodexHooksPath).toBe('function');
    expect(Object.keys(CODEX_EVENT_TO_TYPE).length).toBeGreaterThan(0);
    expect(CODEX_HOOK_EVENTS.length).toBeGreaterThan(0);
  });
});
