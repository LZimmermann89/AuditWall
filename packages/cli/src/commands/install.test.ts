/**
 * `auditwall install|uninstall claude|codex|gemini` und was `auditwall doctor` dazu
 * sagt. Das Eintragen selbst prüft `hook-settings.test.ts` (audit-store).
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { makeTestCtx, run, stderrText, stdoutText, type TestCtx } from '../testing/helpers.js';

const TOT = '"/gibt/es/nicht/node" "/gibt/es/nicht/auditwall-hook.mjs"';
const AGENTEN = [
  { ziel: 'claude', name: 'Claude Code', datei: '.claude/settings.json', kommando: '' },
  { ziel: 'codex', name: 'Codex', datei: '.codex/hooks.json', kommando: ' --codex' },
  { ziel: 'gemini', name: 'Gemini CLI', datei: '.gemini/settings.json', kommando: ' --gemini' },
];

let t: TestCtx;
let home: string;

beforeEach(() => {
  t = makeTestCtx();
  home = path.join(t.root, 'home');
  t.ctx.env['HOME'] = home;
});

afterEach(() => {
  t.cleanup();
});

/** Führt einen Befehl aus und gibt nur dessen Ausgabe zurück. */
async function ausgabe(argv: string[], erwartet = 0): Promise<string> {
  t.stdoutLines.length = 0;
  t.stderrLines.length = 0;
  expect(await run(t, argv)).toBe(erwartet);
  return stdoutText(t) + stderrText(t);
}

function schreibe(datei: string, inhalt: unknown): void {
  mkdirSync(path.dirname(datei), { recursive: true });
  writeFileSync(datei, JSON.stringify(inhalt));
}

const lies = (datei: string): unknown => JSON.parse(readFileSync(datei, 'utf8'));

describe.each(AGENTEN)('install $ziel', ({ ziel, name, datei, kommando }) => {
  let nutzerdatei: string;

  beforeEach(() => {
    nutzerdatei = path.join(home, datei);
  });

  it('trägt die Hooks beim Nutzer ein und sagt, wie es weitergeht', async () => {
    const out = await ausgabe(['install', ziel]);
    expect(out).toContain('alle Projekte dieses Nutzers');
    expect(out).toContain(nutzerdatei);
    expect(out).toContain(`auditwall hook${kommando}`);
    expect(out).toMatch(/Hook-Config-Hash: sha256:[0-9a-f]{64}/);
    expect(out).toContain('Neu hinzugefügt: SessionStart');
    expect(out).toContain(`Neue ${path.basename(datei)} angelegt`);
    expect(out).toContain(`Fertig. Die nächste Sitzung mit ${name} wird aufgezeichnet.`);
    expect(out).toContain(`»auditwall uninstall ${ziel}«`);
    expect(out).not.toMatch(/Ältere Fassungen|Die bisherigen Einträge/);
    expect(readFileSync(nutzerdatei, 'utf8')).toContain(`"command": "auditwall hook${kommando}"`);

    const danach = await ausgabe(['install', ziel, '--user']);
    expect(danach).toContain('bereits vollständig eingetragen');
    expect(danach).not.toContain('Neu hinzugefügt');
    expect(await ausgabe(['doctor'])).not.toContain(`Eintragen mit »auditwall install ${ziel}«`);
  });

  it('trägt sie mit --project im Projekt ein', async () => {
    expect(await ausgabe(['install', ziel, '--project'])).toContain('nur dieses Projekt');
    expect(existsSync(path.join(t.ctx.cwd, datei))).toBe(true);
    expect(existsSync(nutzerdatei)).toBe(false);
  });

  it('lässt Fremdes stehen und entfernt später nur die eigenen Einträge', async () => {
    const fremd = {
      hooks: { SessionStart: [{ hooks: [{ type: 'command', command: 'fremd --log' }] }] },
      andereEinstellung: 42,
    };
    schreibe(nutzerdatei, fremd);
    expect(await ausgabe(['install', ziel])).toContain('Backup der Vorversion:');
    expect(lies(nutzerdatei)).not.toEqual(fremd);

    const out = await ausgabe(['uninstall', ziel]);
    expect(out).toContain('Entfernt aus Events: SessionStart');
    expect(out).toContain('Backup der Vorversion:');
    expect(lies(nutzerdatei)).toEqual(fremd);

    expect(await ausgabe(['uninstall', ziel])).toContain('Keine AuditWall-Hooks gefunden');
  });

  it('meldet beim Entfernen ohne Datei, dass nichts zu tun war', async () => {
    expect(await ausgabe(['uninstall', ziel])).toContain('es war nichts zu entfernen');
  });

  it('sagt nicht »Fertig«, wenn »auditwall« nicht im Suchpfad liegt', async () => {
    t.ctx.env['PATH'] = path.join(t.root, 'bin');
    const out = await ausgabe(['install', ziel], 1);
    expect(out).toContain('ACHTUNG: So startet der Hook nicht, und es wird nichts aufgezeichnet.');
    expect(out).toContain('»npm install -g ./packages/cli«');
    expect(out).not.toContain('Fertig');

    const doctor = await ausgabe(['doctor'], 1);
    expect(doctor).toContain(`[FEHLER]  ${name}, alle Projekte: eingetragen, aber wirkungslos.`);
    expect(doctor).toContain('»npm install -g ./packages/cli«');
    expect(doctor).not.toContain('Neu eintragen');

    // Nach dem Rat aus der Meldung ist alles gut, ohne erneutes Eintragen.
    const programm = path.join(
      t.root,
      'bin',
      `auditwall${process.platform === 'win32' ? '.CMD' : ''}`,
    );
    mkdirSync(path.dirname(programm));
    writeFileSync(programm, '');
    chmodSync(programm, 0o755);
    expect(await ausgabe(['install', ziel])).toContain('Fertig.');
    expect(await ausgabe(['doctor'])).toContain(`[OK]      ${name}, alle Projekte: eingetragen`);
  });

  it('warnt vor einem --command, das es nicht gibt, und ersetzt es beim nächsten Mal', async () => {
    const out = await ausgabe(['install', ziel, '--command', TOT], 1);
    expect(out).toContain('ACHTUNG: So startet der Hook nicht');
    expect(out).toContain('Es fehlt: /gibt/es/nicht/node, /gibt/es/nicht/auditwall-hook.mjs.');

    const doctor = await ausgabe(['doctor'], 1);
    expect(doctor).toContain(`[FEHLER]  ${name}, alle Projekte: eingetragen, aber wirkungslos.`);
    expect(doctor).toContain(`Neu eintragen mit »auditwall install ${ziel}«`);

    const danach = await ausgabe(['install', ziel]);
    expect(danach).toContain('Neu eingetragen: SessionStart');
    expect(danach).toContain('starteten ein Programm oder Skript, das es nicht mehr gibt');
    expect(danach).toContain('Fertig.');
    expect(await ausgabe(['doctor'])).toContain(`[OK]      ${name}, alle Projekte: eingetragen`);
  });

  it('ersetzt Einträge in alter Form und sagt, dass sie nie gewirkt haben', async () => {
    const alt = { type: 'command', command: 'auditwall hook' };
    schreibe(path.join(t.ctx.cwd, datei), { hooks: { SessionStart: [alt] } });
    const doctor = await ausgabe(['doctor'], 1);
    expect(doctor).toContain(`[FEHLER]  ${name}, dieses Projekt: Einträge in alter Form`);
    expect(doctor).toContain(`Beheben mit »auditwall install ${ziel} --project«`);

    const out = await ausgabe(['install', ziel, '--project']);
    expect(out).toContain('Wirkungslose Einträge ersetzt: SessionStart');
    expect(out).toContain('Mit ihnen wurde nichts aufgezeichnet.');
    await ausgabe(['doctor']);
  });

  it('meldet kaputte Einstellungen ohne Programmfehler und ändert sie nicht', async () => {
    mkdirSync(path.dirname(nutzerdatei), { recursive: true });
    writeFileSync(nutzerdatei, '{ kaputt');
    for (const befehl of ['install', 'uninstall']) {
      expect(await ausgabe([befehl, ziel], 2)).toContain('kein gültiges JSON');
    }
    expect(readFileSync(nutzerdatei, 'utf8')).toBe('{ kaputt');
  });

  it('verlangt für den Nutzer ein Home-Verzeichnis und nennt den Ausweg', async () => {
    delete t.ctx.env['HOME'];
    expect(await ausgabe(['install', ziel], 2)).toContain('»--project«');
    await ausgabe(['install', ziel, '--project']);
  });

  it('nimmt --user und --project nicht zugleich', async () => {
    expect(await ausgabe(['install', ziel, '--user', '--project'], 2)).toContain('nur EINEN');
  });
});

describe('install: Besonderheiten', () => {
  it.each(['install', 'uninstall'])(
    '%s nennt bei unbekanntem Ziel die möglichen',
    async (befehl) => {
      const out = await ausgabe([befehl, 'cursor'], 2);
      for (const ziel of ['claude', 'codex', 'gemini', 'aider']) {
        expect(out).toContain(`»auditwall ${befehl} ${ziel}«`);
      }
    },
  );

  it.each([
    ['claude', 'CLAUDE_CONFIG_DIR', 'settings.json'],
    ['codex', 'CODEX_HOME', 'hooks.json'],
  ])('schreibt für %s nach %s, denn nur dort liest der Agent dann', async (ziel, name, datei) => {
    const ordner = path.join(t.root, 'eigene-einstellungen');
    t.ctx.env[name] = ordner;
    await ausgabe(['install', ziel]);
    expect(existsSync(path.join(ordner, datei))).toBe(true);
    expect(await ausgabe(['doctor'])).toContain(path.join(ordner, datei));
  });

  it('meldet, wenn eine ältere Installation mehr Zeit am Sitzungsende bekommt', async () => {
    const datei = path.join(home, '.claude', 'settings.json');
    await ausgabe(['install', 'claude']);
    const text = readFileSync(datei, 'utf8');
    const ohne = text.replace(/,\s*"timeout": \d+/, '');
    expect(ohne).not.toBe(text);
    writeFileSync(datei, ohne);
    const out = await ausgabe(['install', 'claude']);
    expect(out).toContain('Mehr Zeit zum Abschließen langer Akten: SessionEnd');
    expect(out).not.toContain('Neu hinzugefügt');
    expect(readFileSync(datei, 'utf8')).toBe(text);
  });

  it('erklärt bei Codex die Zustimmung und die Grenzen, auch in doctor', async () => {
    const out = await ausgabe(['install', 'codex']);
    expect(out).toContain('»/hooks« eingeben');
    expect(out).toContain('ohne Exit-Code');
    expect(await ausgabe(['doctor'])).toContain('»/hooks« vertraut hast');
    await ausgabe(['uninstall', 'codex']);
    expect(await ausgabe(['doctor'])).not.toContain('»/hooks«');
  });

  it('erklärt bei Gemini CLI, wie Beginn und Ergebnis zusammenfinden', async () => {
    expect(await ausgabe(['install', 'gemini'])).toContain('keine eigene Kennung');
  });

  it('nennt in doctor den Befehl, solange nichts eingetragen ist', async () => {
    const out = await ausgabe(['doctor']);
    for (const { ziel, name } of AGENTEN) {
      expect(out).toContain(`[--]      ${name}, dieses Projekt: nicht eingetragen`);
      expect(out).toContain(`Eintragen mit »auditwall install ${ziel}«`);
    }
  });
});
