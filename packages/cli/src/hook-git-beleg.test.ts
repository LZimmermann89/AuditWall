/**
 * Dateibelege über den echten Hook-Ablauf: Der Stand vor der Aktion entsteht beim
 * Ereignis davor, der Beleg beim Ereignis danach, für jeden Agenten.
 */

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { listSessions, type AuditEvent } from '@auditwall/audit-store';

import { makeTestCtx, run, stderrText, type TestCtx } from './testing/helpers.js';

let t: TestCtx;
let repo: string;

const git = (...args: string[]): void => {
  execFileSync('git', args, { cwd: repo, stdio: 'ignore' });
};
const schreibe = (datei: string, inhalt: string): void => {
  writeFileSync(path.join(repo, datei), inhalt);
};
const vorstaende = (): string[] => {
  try {
    return readdirSync(path.join(t.root, '.auditwall', 'git-vorstand'));
  } catch {
    return [];
  }
};

beforeEach(() => {
  t = makeTestCtx();
  repo = mkdtempSync(path.join(os.tmpdir(), 'auditwall-projekt-'));
  git('init', '-q');
  git('config', 'user.email', 't@t.de');
  git('config', 'user.name', 'Test');
  git('config', 'commit.gpgsign', 'false');
  schreibe('a.txt', 'alt\n');
  schreibe('b.txt', 'alt\n');
  git('add', '-A');
  git('commit', '-qm', 'Stand');
  schreibe('von-hand.txt', 'eigene Notiz\n');
});

afterEach(() => {
  rmSync(repo, { recursive: true, force: true });
  t.cleanup();
});

interface Agent {
  schalter: string[];
  vorher: string;
  nachher: string;
  werkzeug: string;
  kennung: boolean;
}

const CLAUDE: Agent = {
  schalter: [],
  vorher: 'PreToolUse',
  nachher: 'PostToolUse',
  werkzeug: 'Bash',
  kennung: true,
};
const AGENTEN: [string, Agent][] = [
  ['Claude Code', CLAUDE],
  ['Codex', { ...CLAUDE, schalter: ['--codex'] }],
  [
    'Gemini CLI',
    {
      schalter: ['--gemini'],
      vorher: 'BeforeTool',
      nachher: 'AfterTool',
      werkzeug: 'run_shell_command',
      kennung: false,
    },
  ],
];

async function melde(agent: Agent, wann: 'vorher' | 'nachher', command: string): Promise<void> {
  const ereignis = {
    session_id: 'sitzung-1',
    cwd: repo,
    hook_event_name: agent[wann],
    tool_name: agent.werkzeug,
    tool_input: { command },
    ...(agent.kennung ? { tool_use_id: `toolu_${command.replace(/\W/g, '')}` } : {}),
    ...(wann === 'nachher' ? { tool_response: { exit_code: 0 } } : {}),
  };
  expect(await run(t, ['hook', ...agent.schalter], JSON.stringify(ereignis))).toBe(0);
}

/** Dateien je Aktion, in der Reihenfolge ihres Endes. */
function belege(): (AuditEvent['git'] | undefined)[] {
  const [sitzung] = listSessions(t.root);
  return readFileSync(path.join(sitzung?.sessionDir ?? '', 'events.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map((zeile) => JSON.parse(zeile) as AuditEvent)
    .filter((e) => e.event_type === 'tool.post')
    .map((e) => e.git);
}

describe.each(AGENTEN)('Dateibeleg bei %s', (_name, agent) => {
  it('nennt nur, was während der Aktion dazukam', async () => {
    await melde(agent, 'vorher', 'make a');
    schreibe('a.txt', 'neu\n');
    await melde(agent, 'nachher', 'make a');
    schreibe('b.txt', 'von Hand zwischen zwei Aktionen\n');
    await melde(agent, 'vorher', 'make c');
    schreibe('c.txt', 'neu\n');
    await melde(agent, 'nachher', 'make c');

    expect(belege()).toMatchObject([
      {
        compared_to: 'before-action',
        files: [{ path: 'a.txt', change: 'modified' }],
        files_total: 1,
      },
      { compared_to: 'before-action', files: [{ path: 'c.txt', change: 'created' }] },
    ]);
    expect(vorstaende()).toEqual([]);
  });

  it('hält gleichzeitig laufende Aktionen auseinander', async () => {
    await melde(agent, 'vorher', 'lang');
    schreibe('a.txt', 'neu\n');
    await melde(agent, 'vorher', 'kurz');
    schreibe('b.txt', 'neu\n');
    await melde(agent, 'nachher', 'kurz');
    await melde(agent, 'nachher', 'lang');
    expect(belege().map((b) => b?.files?.map((d) => d.path))).toEqual([
      ['b.txt'],
      ['a.txt', 'b.txt'],
    ]);
  });
});

describe('Dateibeleg im Hook', () => {
  it('merkt sich bei gesperrten Aktionen und reinen Leseaktionen nichts', async () => {
    await melde(CLAUDE, 'vorher', 'rm -rf /');
    await melde({ ...CLAUDE, werkzeug: 'Read' }, 'vorher', '');
    expect(vorstaende()).toEqual([]);
    await melde(CLAUDE, 'vorher', 'git push');
    expect(vorstaende()).toHaveLength(1);
  });

  it('sagt, wenn der Stand vor der Aktion fehlt', async () => {
    await melde(CLAUDE, 'nachher', 'make a');
    expect(belege()).toMatchObject([
      { compared_to: 'last-commit', files: [{ path: 'von-hand.txt', change: 'created' }] },
    ]);
  });

  it('zeichnet weiter auf, wenn der Stand nicht abgelegt werden kann', async () => {
    await melde(CLAUDE, 'nachher', 'erste');
    writeFileSync(path.join(t.root, '.auditwall', 'git-vorstand'), 'im Weg');
    await melde(CLAUDE, 'vorher', 'make a');
    expect(stderrText(t)).toContain('Stand vor der Aktion nicht erfasst');
    await melde(CLAUDE, 'nachher', 'make a');
    expect(belege().at(-1)?.compared_to).toBe('last-commit');
    expect(await run(t, ['verify', 'sitzung-1'])).toBe(0);
  });

  it('redigiert Geheimnisse auch im Dateinamen', async () => {
    const geheim = 'AKIAABCDEFGHIJKLMNOP';
    await melde(CLAUDE, 'vorher', 'make a');
    schreibe(`${geheim}.txt`, 'x\n');
    await melde(CLAUDE, 'nachher', 'make a');
    const [sitzung] = listSessions(t.root);
    const akte = readFileSync(path.join(sitzung?.sessionDir ?? '', 'events.jsonl'), 'utf8');
    expect(akte).not.toContain(geheim);
    expect(belege()[0]?.files?.[0]?.path).toBe('[REDACTED:aws-access-key-id].txt');
  });
});
