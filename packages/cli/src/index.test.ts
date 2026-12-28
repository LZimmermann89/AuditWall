import { describe, expect, it } from 'vitest';

import * as api from './index.js';

describe('auditwall (öffentliche API)', () => {
  it('exportiert den offiziellen CLI-Namen und die Kernfunktionen', () => {
    expect(api.CLI_NAME).toBe('auditwall');
    expect(typeof api.runCli).toBe('function');
    expect(typeof api.parseArgs).toBe('function');
    expect(typeof api.parseRawIngestEvent).toBe('function');
    expect(typeof api.runNetworkSelftest).toBe('function');
    expect(typeof api.publicKeyFingerprint).toBe('function');
    expect(typeof api.generalHelp).toBe('function');
  });

  it('liefert konsistente Metadaten (Name/Version)', () => {
    const meta = api.cliMeta();
    expect(meta.name).toBe('auditwall');
    expect(meta.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(api.formatBanner(meta.name, meta.version)).toContain(meta.version);
  });
});
