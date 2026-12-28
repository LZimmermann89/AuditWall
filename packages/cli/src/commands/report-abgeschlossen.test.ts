/**
 * `auditwall report` darf eine abgeschlossene Akte nicht beschädigen: Der Hash von
 * `session.md` steht im Manifest. Hat eine andere AuditWall-Version den Text geschrieben,
 * muss die Datei bleiben, wie sie ist.
 */

import { createHash } from 'node:crypto';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessionsById } from '@auditwall/audit-store';

import { makeTestCtx, run, stdoutText, type TestCtx } from '../testing/helpers.js';

const SID = '9a1b2c3d-aaaa-4bbb-8ccc-1234567890ab';
let t: TestCtx;
let akte: string;
let md: string;

beforeEach(async () => {
  t = makeTestCtx();
  for (const event of [
    { event_type: 'session.start', session_id: SID, agent: { name: 'claude-code' } },
    { event_type: 'prompt.user', session_id: SID, prompt: 'Bitte die Tests ausführen' },
    { event_type: 'session.end', session_id: SID },
  ]) {
    expect(await run(t, ['ingest'], JSON.stringify(event))).toBe(0);
  }
  akte = listSessionsById(t.root, SID)[0]?.sessionDir ?? '';
  md = path.join(akte, 'session.md');
  t.stdoutLines.length = 0;
});

afterEach(() => {
  t.cleanup();
});

/** Stellt eine Akte nach, deren Timeline eine andere Version geschrieben hat. */
function andereVersion(): string {
  const text = `${readFileSync(md, 'utf8')}\nFußzeile einer anderen Version\n`;
  writeFileSync(md, text);
  const manifestPfad = path.join(akte, 'manifest.json');
  const manifest = JSON.parse(readFileSync(manifestPfad, 'utf8')) as {
    files: Record<string, string>;
  };
  manifest.files['session.md'] =
    `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;
  writeFileSync(manifestPfad, `${JSON.stringify(manifest, null, 2)}\n`);
  return text;
}

describe('auditwall report an einer abgeschlossenen Akte', () => {
  it('lässt die Timeline einer anderen Version stehen, die Akte bleibt gültig', async () => {
    const text = andereVersion();
    expect(await run(t, ['verify', SID])).toBe(0);

    expect(await run(t, ['report', SID])).toBe(0);
    expect(stdoutText(t)).toContain('session.md bleibt unverändert');
    expect(readFileSync(md, 'utf8')).toBe(text);
    expect(await run(t, ['verify', SID])).toBe(0);
  });

  it('stellt eine fehlende Timeline derselben Version wieder her', async () => {
    const text = readFileSync(md, 'utf8');
    rmSync(md);
    expect(await run(t, ['verify', SID])).toBe(1);

    expect(await run(t, ['report', SID])).toBe(0);
    expect(stdoutText(t)).toContain('session.md neu erzeugt');
    expect(readFileSync(md, 'utf8')).toBe(text);
    expect(await run(t, ['verify', SID])).toBe(0);
  });
});
