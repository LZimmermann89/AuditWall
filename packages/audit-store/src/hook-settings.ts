/**
 * Trägt die Hooks von AuditWall in die JSON-Einstellungen eines Agenten ein, findet
 * und entfernt sie. Claude Code, Codex und Gemini CLI nutzen dieselbe Form:
 *
 *   { "hooks": { "<Ereignis>": [ { "matcher": "*", "hooks": [ { "command": "…" } ] } ] } }
 *
 * Welche Ereignisse, Matcher und Zeitgrenzen gelten, sagt der jeweilige Adapter.
 *
 *   - Fremde Einträge und Felder bleiben unverändert, auch in einer geteilten Gruppe.
 *   - Vor jeder Änderung entsteht eine Kopie der Datei.
 *   - Ein lebender eigener Eintrag bleibt, wie er ist. Ersetzt wird nur einer, den der
 *     Agent nicht ausführt oder dessen Programm oder Skript es nicht mehr gibt.
 *   - Eine Datei, die kein gültiges JSON ist, wird nicht angefasst.
 */

import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import { canonicalJson } from './canonical.js';
import { missingHookFiles } from './hook-files.js';

/** Für alle Projekte des Nutzers oder nur für eines. */
export type HookScope = 'user' | 'project';

/** Was ein Agent an seinen Einträgen anders hat. */
export interface HookAgent {
  events: readonly string[];
  /** Matcher der Gruppe je Ereignis, ohne Angabe bleibt das Feld weg. */
  matcher?: (event: string) => string | undefined;
  /** Feld `name` am Hook. */
  name?: string;
  /** Zeitgrenze je Ereignis. Ältere eigene Einträge ohne Grenze bekommen sie nachgetragen. */
  timeouts?: Readonly<Record<string, number>>;
}

export interface InstallHooksOptions {
  settingsPath: string;
  /** Vollständiges Kommando; muss als Aufruf von AuditWall erkennbar sein. */
  command: string;
  /** Zeitpunkt für den Namen der Kopie (Vorgabe: jetzt). */
  now?: Date;
}

export interface InstallHooksResult {
  settingsPath: string;
  /** Die Datei gab es vorher nicht. */
  created: boolean;
  /** Es wurde geschrieben. */
  changed: boolean;
  /** Kopie der vorherigen Datei, `null` ohne Änderung oder bei neuer Datei. */
  backupPath: string | null;
  addedEvents: string[];
  alreadyPresentEvents: string[];
  /** Einträge, denen nur die Zeitgrenze fehlte. */
  updatedEvents: string[];
  /** Einträge ohne Gruppe, die der Agent nie ausgeführt hat. */
  repairedEvents: string[];
  /** Einträge, deren Programm oder Skript es nicht mehr gibt. */
  replacedEvents: string[];
  /** Inhalt der Datei nach dem Aufruf. */
  settings: Record<string, unknown>;
}

export interface UninstallHooksResult {
  settingsPath: string;
  /** Die Datei gab es. */
  existed: boolean;
  changed: boolean;
  backupPath: string | null;
  removedEvents: string[];
}

/** Ein wirksamer Eintrag von AuditWall. */
export interface HookEntry {
  event: string;
  matcher: string | null;
  type: string;
  command: string;
}

/** Die Einstellungen lassen sich nicht lesen oder ändern. Die Meldung ist für den Nutzer. */
export class HookSettingsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HookSettingsError';
  }
}

type Eintrag = Record<string, unknown>;

function istObjekt(wert: unknown): wert is Eintrag {
  return typeof wert === 'object' && wert !== null && !Array.isArray(wert);
}

/** Codex nimmt als Kommando auch eine Liste einzelner Teile. */
function kommandoteile(command: unknown): string[] {
  return (Array.isArray(command) ? command : [command]).filter((teil) => typeof teil === 'string');
}

/**
 * AuditWall muss das aufgerufene Programm sein (`auditwall hook`, `auditwall-hook.mjs`).
 * Ein fremder Hook, der den Namen nur erwähnt, würde sonst beim Entfernen mitgelöscht.
 */
const AUFRUF = /(?:^|[\s"'/\\=;&|])auditwall(?:[ \t]+hook|-hook(?:\.[A-Za-z0-9]+)?)(?:[\s"';&|]|$)/;

export function isAuditWallHookCommand(command: unknown): boolean {
  return AUFRUF.test(kommandoteile(command).join(' '));
}

function istEigener(hook: unknown): hook is Eintrag {
  return istObjekt(hook) && isAuditWallHookCommand(hook['command']);
}

/** Hooks einer Gruppe. Ein Eintrag ohne `hooks`-Liste hat keine, der Agent übergeht ihn. */
function hooksDer(gruppe: unknown): readonly unknown[] {
  const hooks = istObjekt(gruppe) ? gruppe['hooks'] : undefined;
  return Array.isArray(hooks) ? hooks : [];
}

/** Ereignisse und ihre Gruppen, tolerant gegen alles andere. */
function ereignisse(einstellungen: unknown): [event: string, gruppen: unknown[]][] {
  const hooks = istObjekt(einstellungen) ? einstellungen['hooks'] : undefined;
  if (!istObjekt(hooks)) return [];
  return Object.entries(hooks).filter((paar): paar is [string, unknown[]] =>
    Array.isArray(paar[1]),
  );
}

function fehlendeDateien(hook: Eintrag): string[] {
  const command = hook['command'];
  return missingHookFiles(typeof command === 'string' ? command : kommandoteile(command));
}

/** Alle wirksamen Einträge von AuditWall, unabhängig von ihrer Reihenfolge in der Datei. */
export function hookEntries(einstellungen: unknown): HookEntry[] {
  const schluessel = (e: HookEntry): string =>
    [e.event, e.matcher ?? '', e.type, e.command].join('\0');
  return ereignisse(einstellungen)
    .flatMap(([event, gruppen]) =>
      gruppen.flatMap((gruppe) =>
        hooksDer(gruppe)
          .filter(istEigener)
          .map((hook): HookEntry => {
            const { matcher } = gruppe as Eintrag;
            return {
              event,
              matcher: typeof matcher === 'string' ? matcher : null,
              type: typeof hook['type'] === 'string' ? hook['type'] : 'command',
              command: kommandoteile(hook['command']).join(' '),
            };
          }),
      ),
    )
    .sort((a, b) => (schluessel(a) < schluessel(b) ? -1 : 1));
}

/** Ist mindestens ein Eintrag da, den der Agent ausführt? */
export function hooksInstalled(einstellungen: unknown): boolean {
  return hookEntries(einstellungen).length > 0;
}

/** Programme und Skripte, die eingetragene Hooks starten und die es nicht gibt. */
export function missingInstalledHookFiles(einstellungen: unknown): string[] {
  const fehlend = ereignisse(einstellungen).flatMap(([, gruppen]) =>
    gruppen.flatMap(hooksDer).filter(istEigener).flatMap(fehlendeDateien),
  );
  return [...new Set(fehlend)];
}

/** Ereignisse mit Einträgen ohne Gruppe, die der Agent ohne Meldung übergeht. */
export function ineffectiveHookEvents(einstellungen: unknown): string[] {
  return ereignisse(einstellungen)
    .filter(([, eintraege]) => eintraege.some(istEigener))
    .map(([event]) => event);
}

/**
 * Hash über die eigenen Einträge für das Feld `hook_config_hash` im Manifest. `kind`
 * trennt die Agenten; bei Claude Code fehlt es seit der ersten Fassung.
 */
export function hashHookEntries(entries: readonly Partial<HookEntry>[], kind?: string): string {
  const inhalt = {
    version: 1,
    marker: 'auditwall',
    entries,
    ...(kind !== undefined ? { kind } : {}),
  };
  return `sha256:${createHash('sha256').update(canonicalJson(inhalt), 'utf8').digest('hex')}`;
}

/** `<Basis>/<Ordner>/<Datei>` für einen Bereich; ohne Basis ein verständlicher Fehler. */
export function hookSettingsPath(
  scope: HookScope,
  opts: { home?: string; cwd?: string },
  ...teile: readonly string[]
): string {
  const basis = scope === 'user' ? opts.home : opts.cwd;
  if (basis === undefined || basis === '') {
    throw new HookSettingsError(
      scope === 'user'
        ? 'Es ist kein Home-Verzeichnis angegeben.'
        : 'Es ist kein Projektordner angegeben.',
    );
  }
  return path.join(basis, ...teile);
}

/** Legt neben einer Datei eine Kopie mit Zeitstempel an und nennt deren Pfad. */
export function backupSettingsFile(datei: string, now: Date = new Date()): string {
  const basis = `${datei}.auditwall-backup-${now.toISOString().replaceAll(':', '-')}`;
  let kopie = basis;
  for (let nr = 2; existsSync(kopie); nr += 1) kopie = `${basis}-${nr}`;
  copyFileSync(datei, kopie);
  return kopie;
}

const UNVERAENDERT = 'Die Datei wurde nicht verändert.';

function lies(datei: string): { einstellungen: Eintrag; gabEs: boolean } {
  if (!existsSync(datei)) return { einstellungen: {}, gabEs: false };
  let text: string;
  try {
    text = readFileSync(datei, 'utf8');
  } catch (fehler) {
    throw new HookSettingsError(`${datei} lässt sich nicht lesen: ${String(fehler)}`);
  }
  let einstellungen: unknown;
  try {
    einstellungen = text.trim() === '' ? {} : JSON.parse(text);
  } catch {
    throw new HookSettingsError(
      `${datei} ist kein gültiges JSON. ${UNVERAENDERT} Bitte die Datei berichtigen oder ` +
        'entfernen und den Befehl wiederholen.',
    );
  }
  if (!istObjekt(einstellungen)) {
    throw new HookSettingsError(`${datei} enthält kein JSON-Objekt. ${UNVERAENDERT}`);
  }
  return { einstellungen, gabEs: true };
}

function schreibe(datei: string, einstellungen: Eintrag): void {
  mkdirSync(path.dirname(datei), { recursive: true });
  writeFileSync(datei, `${JSON.stringify(einstellungen, null, 2)}\n`, 'utf8');
}

/** Ersetzt Elemente einer Liste. Ändert sich nichts, kommt dieselbe Liste zurück. */
function aendere(
  liste: readonly unknown[],
  neuFuer: (element: unknown) => readonly unknown[],
): readonly unknown[] {
  const neu = liste.flatMap(neuFuer);
  return neu.length === liste.length && neu.every((element, i) => element === liste[i])
    ? liste
    : neu;
}

/** Nimmt Hooks heraus, auf die `weg` zutrifft, samt Gruppen, die dadurch leer werden. */
function ohneHooks(
  gruppen: readonly unknown[],
  weg: (hook: unknown) => boolean,
): readonly unknown[] {
  return aendere(gruppen, (gruppe) => {
    if (weg(gruppe)) return [];
    const hooks = hooksDer(gruppe);
    const bleibt = aendere(hooks, (hook) => (weg(hook) ? [] : [hook]));
    if (bleibt === hooks) return [gruppe];
    return bleibt.length > 0 ? [{ ...(gruppe as Eintrag), hooks: bleibt }] : [];
  });
}

/** Trägt eigenen Hooks ohne Zeitgrenze eine nach. */
function mitZeitgrenze(gruppen: readonly unknown[], timeout: number): readonly unknown[] {
  return aendere(gruppen, (gruppe) => {
    const hooks = hooksDer(gruppe);
    const neu = aendere(hooks, (hook) => [
      istEigener(hook) && hook['timeout'] === undefined ? { ...hook, timeout } : hook,
    ]);
    return [neu === hooks ? gruppe : { ...(gruppe as Eintrag), hooks: neu }];
  });
}

/** Trägt die Hooks eines Agenten ein. Ein zweiter Aufruf ändert nichts. */
export function installHooks(agent: HookAgent, options: InstallHooksOptions): InstallHooksResult {
  const { settingsPath, command } = options;
  if (!isAuditWallHookCommand(command)) {
    throw new HookSettingsError(
      `Das Kommando »${command}« ist nicht als Aufruf von AuditWall erkennbar. Es muss ` +
        '»auditwall hook« oder ein Skript »auditwall-hook« (z. B. auditwall-hook.mjs) ' +
        'starten, sonst ließe es sich später nicht wiederfinden und entfernen.',
    );
  }
  const { einstellungen, gabEs } = lies(settingsPath);
  const vorher = einstellungen['hooks'] ?? {};
  if (!istObjekt(vorher)) {
    throw new HookSettingsError(`${settingsPath}: »hooks« ist kein Objekt. ${UNVERAENDERT}`);
  }
  const hooks: Eintrag = { ...vorher };

  const addedEvents: string[] = [];
  const alreadyPresentEvents: string[] = [];
  const updatedEvents: string[] = [];
  const repairedEvents: string[] = [];
  const replacedEvents: string[] = [];
  const zeigtInsLeere = (hook: unknown): boolean =>
    istEigener(hook) &&
    kommandoteile(hook['command']).join(' ') !== command &&
    fehlendeDateien(hook).length > 0;

  for (const event of agent.events) {
    const bisher: unknown = hooks[event] ?? [];
    if (!Array.isArray(bisher)) {
      throw new HookSettingsError(
        `${settingsPath}: »hooks.${event}« ist keine Liste. ${UNVERAENDERT}`,
      );
    }
    const inGruppen = aendere(bisher, (eintrag) => (istEigener(eintrag) ? [] : [eintrag]));
    const lebend = ohneHooks(inGruppen, zeigtInsLeere);
    const vorhanden = lebend.some((gruppe) => hooksDer(gruppe).some(istEigener));
    const timeout = agent.timeouts?.[event];

    let gruppen = lebend;
    if (!vorhanden) {
      // Felder ohne Wert lässt JSON beim Schreiben weg.
      const hook = { name: agent.name, type: 'command', command, timeout };
      gruppen = [...lebend, { matcher: agent.matcher?.(event), hooks: [hook] }];
    } else if (timeout !== undefined) {
      gruppen = mitZeitgrenze(lebend, timeout);
    }

    if (gruppen === bisher) {
      alreadyPresentEvents.push(event);
      continue;
    }
    hooks[event] = gruppen;
    if (inGruppen !== bisher) repairedEvents.push(event);
    else if (lebend !== inGruppen) replacedEvents.push(event);
    else (vorhanden ? updatedEvents : addedEvents).push(event);
  }

  const changed = alreadyPresentEvents.length < agent.events.length;
  let backupPath: string | null = null;
  if (changed) {
    einstellungen['hooks'] = hooks;
    if (gabEs) backupPath = backupSettingsFile(settingsPath, options.now);
    schreibe(settingsPath, einstellungen);
  }
  return {
    settingsPath,
    created: !gabEs,
    changed,
    backupPath,
    addedEvents,
    alreadyPresentEvents,
    updatedEvents,
    repairedEvents,
    replacedEvents,
    settings: einstellungen,
  };
}

/** Entfernt die Hooks von AuditWall und räumt Strukturen ab, die dadurch leer werden. */
export function uninstallHooks(options: {
  settingsPath: string;
  now?: Date;
}): UninstallHooksResult {
  const { settingsPath } = options;
  const { einstellungen, gabEs } = lies(settingsPath);
  const hooks: Eintrag = { ...(einstellungen['hooks'] as Eintrag | undefined) };
  const removedEvents: string[] = [];
  for (const [event, gruppen] of ereignisse(einstellungen)) {
    const bleibt = ohneHooks(gruppen, istEigener);
    if (bleibt === gruppen) continue;
    removedEvents.push(event);
    if (bleibt.length > 0) hooks[event] = bleibt;
    else delete hooks[event];
  }

  const changed = removedEvents.length > 0;
  let backupPath: string | null = null;
  if (changed) {
    if (Object.keys(hooks).length > 0) einstellungen['hooks'] = hooks;
    else delete einstellungen['hooks'];
    backupPath = backupSettingsFile(settingsPath, options.now);
    schreibe(settingsPath, einstellungen);
  }
  return { settingsPath, existed: gabEs, changed, backupPath, removedEvents };
}
