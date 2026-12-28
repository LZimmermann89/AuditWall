import { describe, expect, it } from 'vitest';

import * as auditStore from './index.js';

describe('@auditwall/audit-store: öffentliche API', () => {
  it('exportiert die aktuelle Schema-Version ', () => {
    expect(auditStore.SCHEMA_VERSION).toBe('0.1.0');
    expect(auditStore.schemaVersionSchema.safeParse('0.1.0').success).toBe(true);
    expect(auditStore.schemaVersionSchema.safeParse('9.9.9').success).toBe(false);
  });

  it('exportiert alle Bausteine', () => {
    expect(typeof auditStore.newEventId).toBe('function');
    expect(typeof auditStore.canonicalJson).toBe('function');
    expect(typeof auditStore.computeEventHash).toBe('function');
    expect(typeof auditStore.genesisHash).toBe('function');
    expect(typeof auditStore.appendToChain).toBe('function');
    expect(typeof auditStore.verifyChain).toBe('function');
    expect(typeof auditStore.SessionStore.openSession).toBe('function');
    expect(typeof auditStore.listSessions).toBe('function');
    expect(typeof auditStore.loadSession).toBe('function');
    expect(typeof auditStore.generateSessionMd).toBe('function');
    expect(typeof auditStore.ensureConfig).toBe('function');
    expect(typeof auditStore.ensureKeyPair).toBe('function');
    expect(typeof auditStore.loadPublicKey).toBe('function');
    expect(typeof auditStore.loadPrivateKey).toBe('function');
    expect(typeof auditStore.resolveAuditRoot).toBe('function');
    expect(auditStore.EVENT_TYPES).toContain('tool.post');
    expect(auditStore.DEFAULT_REDACTION_MODE).toBe(2);
  });
});
