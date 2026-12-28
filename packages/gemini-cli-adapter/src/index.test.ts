import { describe, expect, it } from 'vitest';

import {
  ADAPTER_AGENT,
  GEMINI_AGENT_NAME,
  GEMINI_EVENT_TO_TYPE,
  GEMINI_HOOK_EVENTS,
  computeGeminiHookConfigHash,
  installGeminiHooks,
  normalizeGeminiEvent,
  resolveGeminiSettingsPath,
} from './index.js';

describe('@auditwall/gemini-cli-adapter', () => {
  it('exportiert die Agent-Kennung für Gemini CLI', () => {
    expect(ADAPTER_AGENT).toBe('gemini-cli');
    expect(GEMINI_AGENT_NAME).toBe('gemini-cli');
  });

  it('re-exportiert Normalizer, Installer, Hash und Mapping über den Paket-Einstieg', () => {
    expect(typeof normalizeGeminiEvent).toBe('function');
    expect(typeof installGeminiHooks).toBe('function');
    expect(typeof resolveGeminiSettingsPath).toBe('function');
    expect(typeof computeGeminiHookConfigHash).toBe('function');
    expect(Object.keys(GEMINI_EVENT_TO_TYPE).length).toBeGreaterThan(0);
    expect(GEMINI_HOOK_EVENTS.length).toBeGreaterThan(0);
  });
});
