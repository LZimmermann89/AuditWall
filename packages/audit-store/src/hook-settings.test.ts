import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  backupSettingsFile,
  hashHookEntries,
  hookEntries,
  hookSettingsPath,
  hooksInstalled,
  HookSettingsError,
  ineffectiveHookEvents,
  installHooks,
  isAuditWallHookCommand,
  missingInstalledHookFiles,
  uninstallHooks,
  type HookAgent,
  type InstallHooksResult,
} from './hook-settings.js';

const KOMMANDO = 'auditwall hook';
const TOT = '"/gibt/es/nicht/node" "/gibt/es/nicht/auditwall-hook.mjs"';
const AGENT: HookAgent = {
  events: ['Start', 'Werkzeug', 'Ende'],
  matcher: (event) => (event === 'Werkzeug' ? '*' : undefined),
  timeouts: { Ende: 30 },
};

const eigener = { type: 'command', command: KOMMANDO };
const fremder = { type: 'command', command: 'node /opt/fremd/logger.js', timeout: 9 };

let tmp: string;
let settingsPath: string;

beforeEach(() => {
  tmp = mkdtempSync(path.join(os.tmpdir(), 'auditwall-hooks-'));
  settingsPath = path.join(tmp, '.agent', 'settings.json');
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

function schreibe(inhalt: unknown): void {
  mkdirSync(path.dirname(settingsPath), { recursive: true });
  writeFileSync(settingsPath, typeof inhalt === 'string' ? inhalt : JSON.stringify(inhalt));
}

function lies(): Record<string, unknown> {
  return JSON.parse(readFileSync(settingsPath, 'utf8')) as Record<string, unknown>;
}

function gruppen(event: string): unknown {
  return (lies()['hooks'] as Record<string, unknown>)[event];
}

const trageEin = (command = KOMMANDO, agent = AGENT): InstallHooksResult =>
  installHooks(agent, { settingsPath, command });

describe('isAuditWallHookCommand', () => {
  it.each([
    'auditwall hook',
    'auditwall hook --codex',
    'npx auditwall hook --workspace foo',
    '/usr/local/bin/auditwall hook',
    'C:\\Programme\\auditwall hook',
    'AUDITWALL_HOME=/x auditwall hook',
    'node /opt/auditwall/hooks/auditwall-hook.mjs --gemini',
    '"/opt/node" "/opt/auditwall-hook.mjs"',
    '/usr/local/libexec/auditwall-hook',
  ])('erkennt %s', (command) => {
    expect(isAuditWallHookCommand(command)).toBe(true);
  });

  it('erkennt ein Kommando aus einzelnen Teilen', () => {
    expect(isAuditWallHookCommand(['auditwall', 'hook', '--codex'])).toBe(true);
  });

  it.each([
    'echo "run auditwall to audit"',
    'node /opt/fremd/logger.js # auditwall',
    'auditwall doctor',
    'auditwall hooks',
    'mein-auditwall hook',
    '/opt/tools/auditwall-hook-viewer --tail',
    'auditwall-hookify run',
  ])('hält %s für fremd', (command) => {
    expect(isAuditWallHookCommand(command)).toBe(false);
  });

  it.each([undefined, null, 42, {}])('hält %s für fremd', (command) => {
    expect(isAuditWallHookCommand(command)).toBe(false);
  });
});

describe('installHooks', () => {
  it('legt die Datei an, mit Matcher und Zeitgrenze nur dort, wo der Agent sie braucht', () => {
    const ergebnis = trageEin();
    expect(ergebnis).toMatchObject({
      settingsPath,
      created: true,
      changed: true,
      backupPath: null,
      addedEvents: ['Start', 'Werkzeug', 'Ende'],
      alreadyPresentEvents: [],
      updatedEvents: [],
      repairedEvents: [],
      replacedEvents: [],
    });
    expect(lies()).toEqual({
      hooks: {
        Start: [{ hooks: [eigener] }],
        Werkzeug: [{ matcher: '*', hooks: [eigener] }],
        Ende: [{ hooks: [{ ...eigener, timeout: 30 }] }],
      },
    });
    expect(ergebnis.settings).toEqual(lies());
    expect(readFileSync(settingsPath, 'utf8')).toMatch(/^\{\n {2}"hooks"[^]*\}\n$/);
  });

  it('gibt dem Hook einen Namen, wenn der Agent Namen kennt', () => {
    trageEin(KOMMANDO, { events: ['Start'], name: 'auditwall' });
    expect(gruppen('Start')).toEqual([{ hooks: [{ name: 'auditwall', ...eigener }] }]);
  });

  it('lässt fremde Einträge und Felder stehen und hebt die Vorversion auf', () => {
    const vorher = {
      model: 'x',
      hooks: { Werkzeug: [{ matcher: 'Bash', hooks: [fremder] }], Fremd: 'beliebig' },
    };
    schreibe(vorher);
    const ergebnis = trageEin();
    expect(ergebnis.created).toBe(false);
    expect(lies()).toMatchObject({ model: 'x', hooks: { Fremd: 'beliebig' } });
    expect(gruppen('Werkzeug')).toEqual([
      { matcher: 'Bash', hooks: [fremder] },
      { matcher: '*', hooks: [eigener] },
    ]);
    expect(JSON.parse(readFileSync(String(ergebnis.backupPath), 'utf8'))).toEqual(vorher);
  });

  it('ändert beim zweiten Aufruf nichts', () => {
    trageEin();
    const text = readFileSync(settingsPath, 'utf8');
    expect(trageEin()).toMatchObject({
      created: false,
      changed: false,
      backupPath: null,
      addedEvents: [],
      alreadyPresentEvents: ['Start', 'Werkzeug', 'Ende'],
    });
    expect(readFileSync(settingsPath, 'utf8')).toBe(text);
    expect(readdirSync(path.dirname(settingsPath))).toEqual(['settings.json']);
  });

  it('lässt einen lebenden eigenen Eintrag stehen, auch mit anderem Kommando', () => {
    schreibe({ hooks: { Start: [{ hooks: [{ ...eigener, command: 'npx auditwall hook' }] }] } });
    expect(trageEin().alreadyPresentEvents).toEqual(['Start']);
    expect(gruppen('Start')).toEqual([{ hooks: [{ ...eigener, command: 'npx auditwall hook' }] }]);
  });

  it('trägt eine fehlende Zeitgrenze nach, eine selbst gewählte und fremde nicht', () => {
    const ohne = { type: 'command', command: 'fremd.sh' };
    schreibe({ hooks: { Ende: [{ hooks: [ohne] }, { matcher: 'x', hooks: [ohne, eigener] }] } });
    expect(trageEin()).toMatchObject({
      updatedEvents: ['Ende'],
      addedEvents: ['Start', 'Werkzeug'],
    });
    expect(gruppen('Ende')).toEqual([
      { hooks: [ohne] },
      { matcher: 'x', hooks: [ohne, { ...eigener, timeout: 30 }] },
    ]);

    schreibe({ hooks: { Ende: [{ hooks: [{ ...eigener, timeout: 5 }] }] } });
    expect(trageEin().alreadyPresentEvents).toEqual(['Ende']);
    expect(gruppen('Ende')).toEqual([{ hooks: [{ ...eigener, timeout: 5 }] }]);
  });

  it('ersetzt eigene Einträge ohne Gruppe, die der Agent nicht ausführt', () => {
    schreibe({ hooks: { Start: [{ hooks: [fremder] }, eigener], Werkzeug: [eigener] } });
    expect(ineffectiveHookEvents(lies())).toEqual(['Start', 'Werkzeug']);
    expect(hooksInstalled(lies())).toBe(false);

    expect(trageEin()).toMatchObject({
      repairedEvents: ['Start', 'Werkzeug'],
      addedEvents: ['Ende'],
    });
    expect(gruppen('Start')).toEqual([{ hooks: [fremder] }, { hooks: [eigener] }]);
    expect(ineffectiveHookEvents(lies())).toEqual([]);
  });

  it('räumt einen Eintrag ohne Gruppe neben einem wirksamen weg, ohne ihn zu verdoppeln', () => {
    schreibe({ hooks: { Start: [{ hooks: [eigener] }, eigener] } });
    expect(trageEin().repairedEvents).toEqual(['Start']);
    expect(gruppen('Start')).toEqual([{ hooks: [eigener] }]);
  });

  it('ersetzt eigene Einträge, deren Programm oder Skript fehlt, und nur diese', () => {
    const fehlt = { type: 'command', command: '/gibt/es/nicht/fremd.sh' };
    const tot = { type: 'command', command: TOT };
    schreibe({ hooks: { Start: [{ hooks: [fehlt, tot] }], Werkzeug: [{ hooks: [tot] }] } });
    expect(missingInstalledHookFiles(lies())).toEqual([
      '/gibt/es/nicht/node',
      '/gibt/es/nicht/auditwall-hook.mjs',
    ]);

    expect(trageEin()).toMatchObject({
      replacedEvents: ['Start', 'Werkzeug'],
      addedEvents: ['Ende'],
    });
    expect(gruppen('Start')).toEqual([{ hooks: [fehlt] }, { hooks: [eigener] }]);
    expect(gruppen('Werkzeug')).toEqual([{ matcher: '*', hooks: [eigener] }]);
    expect(missingInstalledHookFiles(lies())).toEqual([]);
  });

  it('trägt nichts doppelt ein, wenn neben dem toten Eintrag ein lebender steht', () => {
    schreibe({
      hooks: { Start: [{ hooks: [eigener] }, { hooks: [{ type: 'command', command: TOT }] }] },
    });
    expect(trageEin().replacedEvents).toEqual(['Start']);
    expect(gruppen('Start')).toEqual([{ hooks: [eigener] }]);
  });

  it('bleibt beim zweiten Aufruf ruhig, auch wenn das neue Kommando ins Leere zeigt', () => {
    trageEin(TOT);
    expect(trageEin(TOT).changed).toBe(false);
  });

  it('versteht ein Kommando aus einzelnen Teilen, auch mit Leerzeichen im Pfad', () => {
    const skript = path.join(tmp, 'mit leerzeichen', 'auditwall-hook.mjs');
    const eintrag = { type: 'command', command: [process.execPath, skript, 7] };
    schreibe({ hooks: { Start: [{ hooks: [eintrag] }] } });
    expect(missingInstalledHookFiles(lies())).toEqual([skript]);
    mkdirSync(path.dirname(skript));
    writeFileSync(skript, '');
    expect(missingInstalledHookFiles(lies())).toEqual([]);
    expect(trageEin().alreadyPresentEvents).toEqual(['Start']);
    expect(gruppen('Start')).toEqual([{ hooks: [eintrag] }]);
  });

  it('nimmt eine leere Datei wie leere Einstellungen', () => {
    schreibe('  \n');
    expect(trageEin()).toMatchObject({ created: false, changed: true });
    expect(hooksInstalled(lies())).toBe(true);
  });

  it('weist ein Kommando ab, das sich nicht wiederfinden ließe', () => {
    expect(() => trageEin('node /opt/fremd/x.js')).toThrow(/nicht als Aufruf von AuditWall/);
    expect(existsSync(settingsPath)).toBe(false);
  });

  it.each([
    ['kaputtes JSON', '{ kaputt', /kein gültiges JSON/],
    ['eine Liste', '[]', /kein JSON-Objekt/],
    ['»hooks« als Liste', '{"hooks":[1]}', /»hooks« ist kein Objekt/],
    ['ein Ereignis als Objekt', '{"hooks":{"Ende":{}}}', /»hooks.Ende« ist keine Liste/],
  ])(
    'bricht bei unerwartetem Inhalt ab und rührt die Datei nicht an: %s',
    (_name, text, meldung) => {
      schreibe(text);
      expect(() => trageEin()).toThrow(HookSettingsError);
      expect(() => trageEin()).toThrow(meldung);
      expect(readFileSync(settingsPath, 'utf8')).toBe(text);
      expect(readdirSync(path.dirname(settingsPath))).toEqual(['settings.json']);
    },
  );

  it('nennt die Datei, wenn sie sich nicht lesen lässt', () => {
    mkdirSync(settingsPath, { recursive: true });
    expect(() => trageEin()).toThrow(HookSettingsError);
    expect(() => trageEin()).toThrow(/lässt sich nicht lesen/);
  });
});

describe('uninstallHooks', () => {
  it('stellt nach dem Eintragen den Ausgangszustand her', () => {
    const vorher = { model: 'x', hooks: { Ende: [{ matcher: 'y', hooks: [fremder] }] } };
    schreibe(vorher);
    trageEin();
    const ergebnis = uninstallHooks({ settingsPath });
    expect(ergebnis).toMatchObject({
      settingsPath,
      existed: true,
      changed: true,
      removedEvents: ['Ende', 'Start', 'Werkzeug'],
    });
    expect(hooksInstalled(JSON.parse(readFileSync(String(ergebnis.backupPath), 'utf8')))).toBe(
      true,
    );
    expect(lies()).toEqual(vorher);
  });

  it('entfernt »hooks« ganz, wenn nichts Fremdes darin steht', () => {
    schreibe({ model: 'x' });
    trageEin();
    uninstallHooks({ settingsPath });
    expect(lies()).toEqual({ model: 'x' });
  });

  it('nimmt aus einer geteilten Gruppe nur den eigenen Hook, auch Einträge ohne Gruppe', () => {
    schreibe({
      hooks: { Start: [{ matcher: 'y', hooks: [eigener, fremder] }, eigener], Alt: [eigener] },
    });
    expect(uninstallHooks({ settingsPath }).removedEvents).toEqual(['Start', 'Alt']);
    expect(lies()).toEqual({ hooks: { Start: [{ matcher: 'y', hooks: [fremder] }] } });
  });

  it('lässt fremde Hooks stehen, die den Namen nur erwähnen, und schreibt dann nicht', () => {
    const erwaehnung = { type: 'command', command: 'echo "starte auditwall-Report"' };
    schreibe({ hooks: { Start: [{ hooks: [erwaehnung] }, { hooks: [] }], Ende: 'fremd' } });
    const text = readFileSync(settingsPath, 'utf8');
    expect(uninstallHooks({ settingsPath })).toEqual({
      settingsPath,
      existed: true,
      changed: false,
      backupPath: null,
      removedEvents: [],
    });
    expect(readFileSync(settingsPath, 'utf8')).toBe(text);
  });

  it('kommt ohne Datei aus', () => {
    expect(uninstallHooks({ settingsPath })).toMatchObject({ existed: false, changed: false });
    expect(existsSync(settingsPath)).toBe(false);
  });
});

describe('hookEntries und hashHookEntries', () => {
  const einstellungen = {
    hooks: {
      Werkzeug: [{ matcher: '*', hooks: [fremder, eigener] }],
      Start: [{ hooks: [{ command: ['auditwall', 'hook', '--codex'] }] }, eigener],
    },
  };

  it('nennt nur wirksame eigene Einträge, nach Ereignis sortiert', () => {
    expect(hookEntries(einstellungen)).toEqual([
      { event: 'Start', matcher: null, type: 'command', command: 'auditwall hook --codex' },
      { event: 'Werkzeug', matcher: '*', type: 'command', command: KOMMANDO },
    ]);
  });

  it.each([null, {}, { hooks: 'x' }, { hooks: { A: 'x' } }, { hooks: { A: [{ hooks: 'x' }, 1] } }])(
    'findet in %j nichts',
    (inhalt) => {
      expect(hookEntries(inhalt)).toEqual([]);
      expect(hooksInstalled(inhalt)).toBe(false);
      expect(ineffectiveHookEvents(inhalt)).toEqual([]);
      expect(missingInstalledHookFiles(inhalt)).toEqual([]);
    },
  );

  it('ergibt unabhängig von Reihenfolge und Zeitgrenze denselben Hash', () => {
    const a = { ...eigener, command: 'auditwall hook --a' };
    const b = { ...eigener, command: 'auditwall hook --b', timeout: 3 };
    const hash = (...hooks: unknown[]): string =>
      hashHookEntries(hookEntries({ hooks: { Start: [{ hooks }] } }));
    expect(hash(a, b)).toBe(hash({ ...b, timeout: 8 }, fremder, a));
    expect(hash(a, b)).not.toBe(hash(a));
  });

  it('trennt die Agenten und bleibt über Fassungen hinweg gleich', () => {
    expect(hashHookEntries([])).toBe(
      'sha256:62bd2d35a51b2eb5d60ede9b0b23314d2ab54adc1876df70955ffd1bd26af5a4',
    );
    expect(hashHookEntries([], 'codex')).not.toBe(hashHookEntries([]));
    expect(hashHookEntries([], 'codex')).not.toBe(hashHookEntries([], 'gemini-cli'));
  });
});

describe('hookSettingsPath', () => {
  it('nimmt für den Nutzer das Home-Verzeichnis, für das Projekt dessen Ordner', () => {
    const opts = { home: '/heim', cwd: '/projekt' };
    expect(hookSettingsPath('user', opts, '.x', 'y.json')).toBe(path.join('/heim', '.x', 'y.json'));
    expect(hookSettingsPath('project', opts, '.x')).toBe(path.join('/projekt', '.x'));
  });

  it('verlangt die passende Angabe', () => {
    expect(() => hookSettingsPath('user', { cwd: '/projekt' }, 'x')).toThrow(/Home-Verzeichnis/);
    expect(() => hookSettingsPath('user', { home: '' }, 'x')).toThrow(HookSettingsError);
    expect(() => hookSettingsPath('project', { home: '/heim' }, 'x')).toThrow(/Projektordner/);
  });
});

describe('backupSettingsFile', () => {
  it('überschreibt keine frühere Kopie mit demselben Zeitstempel', () => {
    const jetzt = new Date('2026-07-06T09:00:00.000Z');
    const datei = path.join(tmp, 'a.json');
    const kopien = ['eins', 'zwei', 'drei'].map((inhalt) => {
      writeFileSync(datei, inhalt);
      return backupSettingsFile(datei, jetzt);
    });
    expect(kopien.map((kopie) => path.basename(kopie))).toEqual([
      'a.json.auditwall-backup-2026-07-06T09-00-00.000Z',
      'a.json.auditwall-backup-2026-07-06T09-00-00.000Z-2',
      'a.json.auditwall-backup-2026-07-06T09-00-00.000Z-3',
    ]);
    expect(kopien.map((kopie) => readFileSync(kopie, 'utf8'))).toEqual(['eins', 'zwei', 'drei']);
  });

  it.skipIf(process.platform === 'win32')('behält die Zugriffsrechte der Vorlage', () => {
    const datei = path.join(tmp, 'a.json');
    writeFileSync(datei, '');
    chmodSync(datei, 0o600);
    expect(statSync(backupSettingsFile(datei)).mode & 0o777).toBe(0o600);
  });
});
