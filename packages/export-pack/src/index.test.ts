import { describe, expect, it } from 'vitest';

import { AUDIT_PACK_FILENAME } from './index.js';

describe('@auditwall/export-pack', () => {
  it('exportiert den Audit-Pack-Dateinamen', () => {
    expect(AUDIT_PACK_FILENAME).toBe('auditwall-audit-pack.zip');
  });
});
