/**
 * `auditwall install claude|codex|gemini [--user|--project] [--command <cmd>]`
 * `auditwall uninstall claude|codex|gemini [--user|--project]`
 *
 * Trägt die Hooks von AuditWall in die Einstellungen des Agenten ein bzw. entfernt
 * sie. Fremde Einträge bleiben, vor jeder Änderung entsteht eine Kopie, ein zweiter
 * Aufruf ändert nichts. `--user` (Vorgabe) gilt für alle Projekte, `--project` nur für
 * das aktuelle Arbeitsverzeichnis.
 *
 * Aider hat keine Hooks, siehe `install-aider.ts`.
 */

import { existsSync, readFileSync } from 'node:fs';

import {
  commandNotOnPath,
  hookEntries,
  ineffectiveHookEvents,
  missingHookFiles,
  uninstallHooks,
  type HookScope,
  type InstallHooksOptions,
  type InstallHooksResult,
} from '@auditwall/audit-store';
import {
  computeHookConfigHash,
  installClaudeHooks,
  resolveClaudeSettingsPath,
} from '@auditwall/claude-adapter';
import {
  computeCodexHookConfigHash,
  installCodexHooks,
  resolveCodexHooksPath,
} from '@auditwall/codex-adapter';
import {
  computeGeminiHookConfigHash,
  installGeminiHooks,
  resolveGeminiSettingsPath,
} from '@auditwall/gemini-cli-adapter';

import type { ParsedArgs } from '../args.js';
import { CliError, homeFromEnv, type CliContext } from '../context.js';
import { claudeUserSettingsPath } from '../recording-status.js';

/** Alles, was sich zwischen den Agenten unterscheidet. */
export interface HookAgentCli {
  /** Wort hinter `auditwall install`. */
  ziel: 'claude' | 'codex' | 'gemini';
  name: string;
  datei: string;
  /** Vorgabe für `--command`. Der Schalter sagt dem Hook, wessen Ereignisse kommen. */
  kommando: string;
  nutzerdatei: (env: NodeJS.ProcessEnv) => string | null;
  projektdatei: (cwd: string) => string;
  installiere: (options: InstallHooksOptions) => InstallHooksResult;
  hash: (einstellungen: unknown) => string;
  /** Was nach dem Eintragen noch zu wissen oder zu tun ist. */
  hinweise: readonly string[];
}

export const HOOK_AGENTEN: readonly HookAgentCli[] = [
  {
    ziel: 'claude',
    name: 'Claude Code',
    datei: 'settings.json',
    kommando: 'auditwall hook',
    nutzerdatei: claudeUserSettingsPath,
    projektdatei: (cwd) => resolveClaudeSettingsPath('project', { cwd }),
    installiere: installClaudeHooks,
    hash: computeHookConfigHash,
    hinweise: [],
  },
  {
    ziel: 'codex',
    name: 'Codex',
    datei: 'hooks.json',
    kommando: 'auditwall hook --codex',
    nutzerdatei: (env) => {
      const home = homeFromEnv(env);
      if (home === undefined) return null;
      return resolveCodexHooksPath('user', { home, codexHome: env['CODEX_HOME'] });
    },
    projektdatei: (cwd) => resolveCodexHooksPath('project', { cwd }),
    installiere: installCodexHooks,
    hash: computeCodexHookConfigHash,
    hinweise: [
      'Hinweis zum Erfassungsgrad: Codex meldet Shell-Befehle ohne Exit-Code und die Websuche ' +
        'gar nicht. Sperren wirken; statt einer Rückfrage erscheint in Codex nur eine Warnung.',
      'WICHTIG: Codex führt neue und geänderte Hooks erst aus, wenn du ihnen vertraut hast. ' +
        'Codex starten, »/hooks« eingeben und die Einträge von AuditWall bestätigen. Bis dahin ' +
        'zeichnet AuditWall nichts auf und sperrt nichts.',
    ],
  },
  {
    ziel: 'gemini',
    name: 'Gemini CLI',
    datei: 'settings.json',
    kommando: 'auditwall hook --gemini',
    nutzerdatei: (env) => {
      const home = homeFromEnv(env);
      return home === undefined ? null : resolveGeminiSettingsPath('user', { home });
    },
    projektdatei: (cwd) => resolveGeminiSettingsPath('project', { cwd }),
    installiere: installGeminiHooks,
    hash: computeGeminiHookConfigHash,
    hinweise: [
      'Hinweis zum Erfassungsgrad: Gemini CLI meldet Beginn und Ende der Sitzung, Eingabe, ' +
        'Endantwort und jeden Werkzeugaufruf. Die Aufrufe tragen keine eigene Kennung, ' +
        'Beginn und Ergebnis ordnet AuditWall deshalb nach Reihenfolge und Inhalt zu.',
    ],
  },
];

/** Ermittelt den Bereich aus den Schaltern (`--user` als Vorgabe). */
function resolveScope(args: ParsedArgs): HookScope {
  const project = args.flags.has('project');
  if (args.flags.has('user') && project) {
    throw new CliError('Bitte nur EINEN Bereich angeben: entweder --user oder --project.');
  }
  return project ? 'project' : 'user';
}

function zieldatei(agent: HookAgentCli, scope: HookScope, ctx: CliContext): string {
  const datei = scope === 'user' ? agent.nutzerdatei(ctx.env) : agent.projektdatei(ctx.cwd);
  if (datei !== null) return datei;
  throw new CliError(
    'Kein Home-Verzeichnis gefunden (HOME/USERPROFILE nicht gesetzt). Für ein einzelnes ' +
      'Projekt stattdessen »--project« verwenden.',
  );
}

const BEREICH: Record<HookScope, string> = {
  user: 'alle Projekte dieses Nutzers',
  project: 'nur dieses Projekt',
};

/**
 * Was einem Hook-Kommando zum Starten fehlt, samt Ausweg, sonst `null`. Der Agent
 * arbeitet in diesem Fall ohne Aufzeichnung und Sperren weiter.
 */
export function startHindernis(command: string, env: NodeJS.ProcessEnv): string | null {
  const dateien = missingHookFiles(command);
  if (dateien.length > 0) {
    return `Es fehlt: ${dateien.join(', ')}.`;
  }
  const programm = commandNotOnPath(command, env);
  if (programm === null) return null;
  return programm === 'auditwall'
    ? 'Der Befehl »auditwall« liegt nicht im Suchpfad (PATH). Im Ordner von AuditWall einmal ' +
        '»npm install -g ./packages/cli« ausführen.'
    : `Der Befehl »${programm}« liegt nicht im Suchpfad (PATH).`;
}

/** Führt `auditwall install <agent>` aus. Exit-Code 1, wenn der Hook nicht starten kann. */
export function runInstall(agent: HookAgentCli, ctx: CliContext, args: ParsedArgs): number {
  const scope = resolveScope(args);
  const settingsPath = zieldatei(agent, scope, ctx);
  const command = args.options['command'] ?? agent.kommando;
  const ergebnis = agent.installiere({ settingsPath, command });

  ctx.out(`AuditWall in ${agent.name} eintragen`);
  ctx.out('');
  ctx.out(`Gilt für:         ${BEREICH[scope]}`);
  ctx.out(`Datei:            ${ergebnis.settingsPath}`);
  ctx.out(`Hook-Kommando:    ${command}`);
  ctx.out(`Hook-Config-Hash: ${agent.hash(ergebnis.settings)}`);
  ctx.out('');

  const zeile = (text: string, events: readonly string[]): void => {
    if (events.length > 0) ctx.out(`${text}: ${events.join(', ')}`);
  };
  if (!ergebnis.changed) {
    ctx.out('Die Hooks sind bereits vollständig eingetragen, es wurde nichts geändert.');
  }
  zeile('Neu hinzugefügt', ergebnis.addedEvents);
  zeile('Mehr Zeit zum Abschließen langer Akten', ergebnis.updatedEvents);
  zeile('Wirkungslose Einträge ersetzt', ergebnis.repairedEvents);
  if (ergebnis.repairedEvents.length > 0) {
    ctx.out(
      'Ältere Fassungen von AuditWall haben sie in einer Form eingetragen, die der Agent ohne ' +
        'Meldung übergeht. Mit ihnen wurde nichts aufgezeichnet.',
    );
  }
  zeile('Neu eingetragen', ergebnis.replacedEvents);
  if (ergebnis.replacedEvents.length > 0) {
    ctx.out('Die bisherigen Einträge starteten ein Programm oder Skript, das es nicht mehr gibt.');
  }
  zeile('Bereits vorhanden', ergebnis.alreadyPresentEvents);
  if (ergebnis.created) ctx.out(`Neue ${agent.datei} angelegt (es gab noch keine).`);
  if (ergebnis.backupPath !== null) ctx.out(`Backup der Vorversion: ${ergebnis.backupPath}`);

  for (const hinweis of agent.hinweise) {
    ctx.out('');
    ctx.out(hinweis);
  }

  const eingetragen = new Set(hookEntries(ergebnis.settings).map((eintrag) => eintrag.command));
  const hindernis = [...eingetragen].map((k) => startHindernis(k, ctx.env)).find((h) => h !== null);
  ctx.out('');
  if (hindernis !== undefined) {
    ctx.out(
      `ACHTUNG: So startet der Hook nicht, und es wird nichts aufgezeichnet. ${hindernis} ` +
        'Danach mit »auditwall doctor« prüfen.',
    );
    return 1;
  }
  ctx.out(
    `Fertig. Die nächste Sitzung mit ${agent.name} wird aufgezeichnet. Prüfen mit »auditwall ` +
      `doctor«, entfernen mit »auditwall uninstall ${agent.ziel}«.`,
  );
  return 0;
}

/** Führt `auditwall uninstall <agent>` aus. */
export function runUninstall(agent: HookAgentCli, ctx: CliContext, args: ParsedArgs): number {
  const scope = resolveScope(args);
  const settingsPath = zieldatei(agent, scope, ctx);
  const ergebnis = uninstallHooks({ settingsPath });

  ctx.out(`AuditWall aus ${agent.name} entfernen`);
  ctx.out('');
  ctx.out(`Gilt für: ${BEREICH[scope]}`);
  ctx.out(`Datei:    ${ergebnis.settingsPath}`);
  ctx.out('');

  if (!ergebnis.existed) {
    ctx.out(`Keine ${agent.datei} vorhanden, es war nichts zu entfernen.`);
  } else if (!ergebnis.changed) {
    ctx.out(
      'Keine AuditWall-Hooks gefunden, es wurde nichts geändert. Fremde Hooks und übrige ' +
        'Einstellungen bleiben unangetastet.',
    );
  } else {
    ctx.out(`Entfernt aus Events: ${ergebnis.removedEvents.join(', ')}`);
    ctx.out(`Backup der Vorversion: ${String(ergebnis.backupPath)}`);
    ctx.out('');
    ctx.out(
      'Rückstandsfrei entfernt: Nur die Einträge von AuditWall wurden gelöscht, fremde Hooks ' +
        'und Einstellungen sind geblieben.',
    );
  }
  return 0;
}

/** Zustand der Hooks in einer Einstellungsdatei, für `auditwall doctor`. */
export interface HookStatus {
  /** Die Datei gibt es. */
  exists: boolean;
  /** Mindestens ein wirksamer Eintrag. */
  installed: boolean;
  /** Zahl der Ereignisse mit wirksamem Eintrag. */
  eventCount: number;
  /** Ereignisse mit Einträgen, die der Agent nie ausführt. */
  ineffectiveEvents: string[];
  /** Kommandos der wirksamen Einträge. */
  commands: string[];
  hookConfigHash: string | null;
}

/** Liest den Zustand, ohne zu schreiben. Eine fehlende oder kaputte Datei heißt: kein Hook. */
export function inspectHooks(agent: HookAgentCli, settingsPath: string): HookStatus {
  const exists = existsSync(settingsPath);
  let einstellungen: unknown = null;
  try {
    einstellungen = JSON.parse(readFileSync(settingsPath, 'utf8'));
  } catch {
    // Siehe oben.
  }
  const entries = hookEntries(einstellungen);
  return {
    exists,
    installed: entries.length > 0,
    eventCount: new Set(entries.map((eintrag) => eintrag.event)).size,
    ineffectiveEvents: ineffectiveHookEvents(einstellungen),
    commands: [...new Set(entries.map((eintrag) => eintrag.command))],
    hookConfigHash: entries.length > 0 ? agent.hash(einstellungen) : null,
  };
}
