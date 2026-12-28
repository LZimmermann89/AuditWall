/**
 * Zeichnet AuditWall die Sitzungen von Claude Code noch auf? Gelesen werden
 * die Einstellungsdateien, in denen Hooks stehen oder abgeschaltet werden.
 *
 * Nicht zu sehen sind Vorgaben der Organisation, die über die
 * Geräteverwaltung oder die Verwaltungskonsole kommen, und Schalter beim
 * Start (`--settings`, `--bare`).
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';

import { hookEntries } from '@auditwall/audit-store';
import { AUDITWALL_HOOK_EVENTS, resolveClaudeSettingsPath } from '@auditwall/claude-adapter';

import { ordnerMitGit } from './git-snapshot.js';

/** Eine Einstellungsdatei samt der Bezeichnung für Akte und Meldungen (ohne Pfad). */
export interface SettingsFile {
  bezeichnung: string;
  pfad: string;
  /** Von der Organisation vorgegeben: gilt vor allen anderen Dateien. */
  verwaltet?: boolean;
}

export interface RecordingStatus {
  /** Datei, die die Hooks von AuditWall gerade abschaltet. */
  abgeschaltetIn: SettingsFile | null;
  /** Ereignisse, für die in mindestens einer Datei ein AuditWall-Hook steht. */
  ereignisse: ReadonlySet<string>;
  /** Dateien, die es gibt, die sich aber nicht lesen ließen. Claude Code übergeht sie. */
  unlesbar: readonly SettingsFile[];
}

/** Ordner der Einstellungen eines Nutzers; `CLAUDE_CONFIG_DIR` geht vor `~/.claude`. */
export function claudeUserSettingsPath(env: NodeJS.ProcessEnv): string | null {
  const gesetzt = (name: string): string | undefined => {
    const wert = env[name];
    return wert !== undefined && wert.trim() !== '' ? wert : undefined;
  };
  const configDir = gesetzt('CLAUDE_CONFIG_DIR');
  if (configDir !== undefined) return resolveClaudeSettingsPath('user', { configDir });
  const home = gesetzt('HOME') ?? gesetzt('USERPROFILE');
  return home !== undefined ? resolveClaudeSettingsPath('user', { home }) : null;
}

/** Datei, mit der eine Organisation Claude Code auf dem Rechner einstellt. */
export function managedSettingsPath(plattform: NodeJS.Platform = process.platform): string {
  if (plattform === 'darwin') {
    return '/Library/Application Support/ClaudeCode/managed-settings.json';
  }
  return plattform === 'win32'
    ? 'C:\\Program Files\\ClaudeCode\\managed-settings.json'
    : '/etc/claude-code/managed-settings.json';
}

/**
 * Hauptordner des Git-Projekts, in dem `ordner` liegt. Bei einem weiteren
 * Arbeitsbaum ist es der Ordner des ursprünglichen Projekts.
 */
function gitHauptordner(ordner: string): string | null {
  const hier = ordnerMitGit(ordner);
  if (hier === null) return null;
  try {
    const verweis = /^gitdir:\s*(.+?)[\\/]\.git[\\/]worktrees[\\/]/.exec(
      readFileSync(path.join(hier, '.git'), 'utf8'),
    )?.[1];
    return verweis !== undefined ? path.resolve(hier, verweis) : hier;
  } catch {
    return hier; // `.git` ist ein Ordner: Hier liegt das ursprüngliche Projekt.
  }
}

/** Alle Einstellungsdateien, die mit dem höchsten Vorrang zuerst. */
export function claudeSettingsFiles(
  env: NodeJS.ProcessEnv,
  projekt: string,
  verwaltet: string = managedSettingsPath(),
): SettingsFile[] {
  const lokal = 'eigene Projekteinstellungen (.claude/settings.local.json)';
  const wurzel = gitHauptordner(projekt);
  const nutzer = claudeUserSettingsPath(env);
  return [
    { bezeichnung: 'Vorgaben der Organisation', pfad: verwaltet, verwaltet: true },
    ...(wurzel !== null && wurzel !== path.resolve(projekt)
      ? [{ bezeichnung: lokal, pfad: path.join(wurzel, '.claude', 'settings.local.json') }]
      : []),
    { bezeichnung: lokal, pfad: path.join(projekt, '.claude', 'settings.local.json') },
    {
      bezeichnung: 'Projekteinstellungen (.claude/settings.json)',
      pfad: resolveClaudeSettingsPath('project', { cwd: projekt }),
    },
    ...(nutzer !== null ? [{ bezeichnung: 'Nutzereinstellungen', pfad: nutzer }] : []),
  ];
}

export function claudeRecordingStatus(dateien: readonly SettingsFile[]): RecordingStatus {
  const verwalteteEreignisse = new Set<string>();
  const eigeneEreignisse = new Set<string>();
  const unlesbar: SettingsFile[] = [];
  let alleAus: SettingsFile | null = null;
  let eigeneAus: SettingsFile | null = null;
  let entschieden = false;

  for (const datei of dateien) {
    let settings: unknown;
    try {
      settings = JSON.parse(readFileSync(datei.pfad, 'utf8'));
    } catch (fehler) {
      const code = (fehler as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT' && code !== 'ENOTDIR') unlesbar.push(datei);
      continue;
    }
    if (typeof settings !== 'object' || settings === null) continue;
    const ziel = datei.verwaltet === true ? verwalteteEreignisse : eigeneEreignisse;
    for (const eintrag of hookEntries(settings)) ziel.add(eintrag.event);

    const { disableAllHooks, allowManagedHooksOnly } = settings as Record<string, unknown>;
    if (datei.verwaltet === true) {
      if (disableAllHooks === true) alleAus = datei;
      if (allowManagedHooksOnly === true) eigeneAus = datei;
    }
    // Es gilt der Wert mit dem höchsten Vorrang: Ein `false` im Projekt hebt
    // ein `true` beim Nutzer auf.
    if (!entschieden && typeof disableAllHooks === 'boolean') {
      entschieden = true;
      if (disableAllHooks) eigeneAus ??= datei;
    }
  }

  // Vorgegebene Hooks laufen weiter, auch wenn der Nutzer seine abschaltet.
  if (alleAus === null && verwalteteEreignisse.size > 0) {
    const eigene = eigeneAus === null ? eigeneEreignisse : [];
    return {
      abgeschaltetIn: null,
      ereignisse: new Set([...verwalteteEreignisse, ...eigene]),
      unlesbar,
    };
  }
  return { abgeschaltetIn: alleAus ?? eigeneAus, ereignisse: eigeneEreignisse, unlesbar };
}

/** Ereignisse, die AuditWall aufzeichnet, für die aber kein Hook eingetragen ist. */
export function fehlendeEreignisse(status: RecordingStatus): string[] {
  return AUDITWALL_HOOK_EVENTS.filter((ereignis) => !status.ereignisse.has(ereignis));
}
