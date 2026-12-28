import { describe, expect, it } from 'vitest';

import {
  ADAPTER_AGENT,
  AIDER_AGENT_NAME,
  AIDER_EVENT_TO_TYPE,
  AIDER_MANAGED_KEYS,
  computeAiderConfigHash,
  installAiderConfig,
  normalizeAiderEvent,
  parseAiderJsonl,
  resolveAiderConfigPath,
} from './index.js';

describe('@auditwall/aider-adapter', () => {
  it('exportiert die Agent-Kennung für Aider', () => {
    expect(ADAPTER_AGENT).toBe('aider');
    expect(AIDER_AGENT_NAME).toBe('aider');
  });

  it('re-exportiert Parser, Normalizer, Installer, Hash und Mapping über den Paket-Einstieg', () => {
    expect(typeof parseAiderJsonl).toBe('function');
    expect(typeof normalizeAiderEvent).toBe('function');
    expect(typeof installAiderConfig).toBe('function');
    expect(typeof resolveAiderConfigPath).toBe('function');
    expect(typeof computeAiderConfigHash).toBe('function');
    expect(Object.keys(AIDER_EVENT_TO_TYPE).length).toBe(3);
    expect(AIDER_MANAGED_KEYS.length).toBe(3);
  });
});
