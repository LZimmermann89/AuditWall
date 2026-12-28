/**
 * Tests des Policy-Audit-Protokolls (ohne Electron): deterministische
 * Hash-Verkettung der Einträge und das contained Anhängen unter
 * `<root>/.auditwall/`. Jede Policy-Änderung erzeugt genau einen verketteten
 * Eintrag (tamper-evident, analog zur Session-Kette).
 */

import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  appendPolicyAuditEntry,
  buildPolicyAuditEntry,
  policyAuditGenesis,
  policyAuditPath,
  readLastPolicyAuditHash,
} from './policy-audit.js';

let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-polaudit-'));
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('buildPolicyAuditEntry (rein, deterministisch)', () => {
  it('ist deterministisch für dieselbe Eingabe', () => {
    const felder = {
      observedAt: '2026-07-06T00:00:00.000Z',
      summary: 's',
      ruleCount: 1,
      changes: ['x'],
    };
    const a = buildPolicyAuditEntry(policyAuditGenesis(), felder);
    const b = buildPolicyAuditEntry(policyAuditGenesis(), felder);
    expect(a.entry_hash).toBe(b.entry_hash);
    expect(a.entry_hash.startsWith('sha256:')).toBe(true);
  });

  it('verkettet den Vorgänger-Hash (jede Änderung bindet die vorige)', () => {
    const erst = buildPolicyAuditEntry(policyAuditGenesis(), {
      observedAt: '2026-07-06T00:00:00.000Z',
      summary: 's1',
      ruleCount: 0,
      changes: [],
    });
    const zweit = buildPolicyAuditEntry(erst.entry_hash, {
      observedAt: '2026-07-06T00:01:00.000Z',
      summary: 's2',
      ruleCount: 1,
      changes: ['a'],
    });
    expect(zweit.prev_entry_hash).toBe(erst.entry_hash);
    expect(zweit.entry_hash).not.toBe(erst.entry_hash);
  });
});

describe('appendPolicyAuditEntry (contained)', () => {
  it('legt das Protokoll unter <root>/.auditwall/ an und verkettet Einträge', () => {
    const e1 = appendPolicyAuditEntry(root, {
      observedAt: '2026-07-06T00:00:00.000Z',
      summary: 's1',
      ruleCount: 0,
      changes: [],
    });
    const e2 = appendPolicyAuditEntry(root, {
      observedAt: '2026-07-06T00:01:00.000Z',
      summary: 's2',
      ruleCount: 1,
      changes: ['a'],
    });

    const pfad = policyAuditPath(root);
    expect(existsSync(pfad)).toBe(true);
    // Contained: liegt innerhalb der Audit-Wurzel.
    expect(path.relative(root, pfad).startsWith('..')).toBe(false);

    const zeilen = readFileSync(pfad, 'utf8').trim().split('\n');
    expect(zeilen).toHaveLength(2);
    expect(e1.prev_entry_hash).toBe(policyAuditGenesis());
    expect(e2.prev_entry_hash).toBe(e1.entry_hash);
    expect(readLastPolicyAuditHash(root)).toBe(e2.entry_hash);
  });
});
