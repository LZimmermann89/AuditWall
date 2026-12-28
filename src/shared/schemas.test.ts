/**
 * Tests der IPC-Request-Schemas (Positiv-/Negativfälle) — die
 * Vertrauensgrenze muss fehlerhafte Eingaben fail-closed ablehnen.
 */

import { describe, expect, it } from 'vitest';

import { IPC } from './channels.js';
import {
  emptyRequestSchema,
  refRequestSchema,
  REQUEST_SCHEMAS,
  workspaceRequestSchema,
} from './schemas.js';

describe('refRequestSchema', () => {
  it('akzeptiert eine gültige Referenz', () => {
    expect(refRequestSchema.safeParse({ ref: 'session-abc123' }).success).toBe(true);
  });

  it('lehnt eine leere Referenz ab', () => {
    expect(refRequestSchema.safeParse({ ref: '' }).success).toBe(false);
  });

  it('lehnt eine zu lange Referenz ab', () => {
    expect(refRequestSchema.safeParse({ ref: 'a'.repeat(513) }).success).toBe(false);
  });

  it('lehnt Steuerzeichen (inkl. Nullbyte) ab', () => {
    expect(refRequestSchema.safeParse({ ref: 'a\0b' }).success).toBe(false);
    expect(refRequestSchema.safeParse({ ref: 'a\nb' }).success).toBe(false);
  });

  it('lehnt zusätzliche Felder ab (strict)', () => {
    expect(refRequestSchema.safeParse({ ref: 'x', extra: 1 }).success).toBe(false);
  });

  it('lehnt eine fehlende Referenz ab', () => {
    expect(refRequestSchema.safeParse({}).success).toBe(false);
  });
});

describe('workspaceRequestSchema', () => {
  it('akzeptiert null (alle Workspaces)', () => {
    expect(workspaceRequestSchema.safeParse({ workspace: null }).success).toBe(true);
  });

  it('akzeptiert einen Workspace-Namen', () => {
    expect(workspaceRequestSchema.safeParse({ workspace: 'firma-x' }).success).toBe(true);
  });

  it('lehnt eine Zahl als Workspace ab', () => {
    expect(workspaceRequestSchema.safeParse({ workspace: 42 }).success).toBe(false);
  });
});

describe('emptyRequestSchema', () => {
  it('akzeptiert ein leeres Objekt', () => {
    expect(emptyRequestSchema.safeParse({}).success).toBe(true);
  });

  it('lehnt Felder ab (strict)', () => {
    expect(emptyRequestSchema.safeParse({ a: 1 }).success).toBe(false);
  });
});

describe('REQUEST_SCHEMAS', () => {
  it('deckt jeden bekannten Kanal ab', () => {
    for (const channel of Object.values(IPC)) {
      expect(REQUEST_SCHEMAS[channel]).toBeDefined();
    }
  });
});
