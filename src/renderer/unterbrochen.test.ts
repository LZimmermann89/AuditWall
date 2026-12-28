import { describe, expect, it } from 'vitest';

import type { AdapterInstallStatus, RecordableProject, SetupStatus } from '../shared/types.js';
import {
  brauchtCodexZustimmung,
  unterbrochenText,
  unterbrocheneAufzeichnungen,
} from './unterbrochen.js';

const OHNE: AdapterInstallStatus = {
  installedUser: false,
  installedProject: false,
  brokenUser: false,
  brokenProject: false,
};

function status(mehr: Partial<SetupStatus> = {}): SetupStatus {
  return {
    auditRoot: 'AuditWall',
    keysPresent: true,
    claude: OHNE,
    codex: OHNE,
    hookNode: '/opt/homebrew/bin/node',
    hookHindernis: null,
    lastSelftest: null,
    redactionMode: 2,
    ...mehr,
  };
}

function projekt(name: string, broken: boolean): RecordableProject {
  return {
    projectPath: `/p/${name}`,
    projectName: name,
    recording: !broken,
    broken,
    running: false,
  };
}

describe('unterbrocheneAufzeichnungen', () => {
  it('ist leer, solange alles startet', () => {
    expect(unterbrocheneAufzeichnungen(status(), [projekt('a', false)])).toEqual([]);
  });

  it('nennt Agenten und Projekte mit allem, was das Neueintragen braucht', () => {
    const kaputt = { ...OHNE, installedUser: true, brokenUser: true };
    const eintraege = unterbrocheneAufzeichnungen(status({ claude: kaputt, codex: kaputt }), [
      projekt('a', false),
      projekt('b', true),
    ]);
    expect(eintraege).toEqual([
      { art: 'agent', adapter: 'claude', scope: 'user', name: 'Claude Code' },
      { art: 'agent', adapter: 'codex', scope: 'user', name: 'Codex' },
      { art: 'projekt', projectPath: '/p/b', name: 'Projekt „b“' },
    ]);
    expect(unterbrochenText(eintraege)).toBe('Claude Code, Codex, Projekt „b“');
    expect(brauchtCodexZustimmung(eintraege)).toBe(true);
    expect(brauchtCodexZustimmung(eintraege.slice(2))).toBe(false);
  });

  it('nennt einen Agenten nur einmal, auch wenn beide Einträge fehlen', () => {
    const beide = { ...OHNE, brokenUser: true, brokenProject: true };
    const eintraege = unterbrocheneAufzeichnungen(status({ claude: beide }), []);
    expect(eintraege.map((e) => (e.art === 'agent' ? e.scope : null))).toEqual(['user', 'project']);
    expect(unterbrochenText(eintraege)).toBe('Claude Code');
    expect(brauchtCodexZustimmung(eintraege)).toBe(false);
  });
});
