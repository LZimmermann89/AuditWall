import { describe, expect, it } from 'vitest';

import {
  DEFAULT_REDACTION_MODE,
  REDACTION_MODES,
  SECRET_PATTERNS,
  SECRET_PATTERN_IDS,
  applyRedactionMode,
  buildRedactionEntries,
  decryptRaw,
  encryptRaw,
  generateRedactionReport,
  redactText,
  redactValue,
} from './index.js';

describe('@auditwall/redactor', () => {
  it('exportiert die drei Redaktionsmodi', () => {
    expect(REDACTION_MODES).toEqual(['minimal', 'standard', 'vollbeleg']);
  });

  it('verwendet "standard" als Default (Redaction by default)', () => {
    expect(DEFAULT_REDACTION_MODE).toBe('standard');
    expect(REDACTION_MODES).toContain(DEFAULT_REDACTION_MODE);
  });

  it('exportiert die vollständige öffentliche API', () => {
    expect(typeof redactText).toBe('function');
    expect(typeof redactValue).toBe('function');
    expect(typeof applyRedactionMode).toBe('function');
    expect(typeof encryptRaw).toBe('function');
    expect(typeof decryptRaw).toBe('function');
    expect(typeof buildRedactionEntries).toBe('function');
    expect(typeof generateRedactionReport).toBe('function');
    expect(SECRET_PATTERNS.length).toBe(SECRET_PATTERN_IDS.length);
  });

  it('deckt die geforderten Secret-Klassen ab', () => {
    for (const id of [
      'aws-access-key-id',
      'aws-secret-access-key',
      'anthropic-api-key',
      'openai-api-key',
      'github-token',
      'slack-token',
      'jwt',
      'private-key-block',
      'env-assignment',
      'url-credentials',
      'generic-api-key',
      'high-entropy',
    ]) {
      expect(SECRET_PATTERN_IDS).toContain(id);
    }
  });
});
