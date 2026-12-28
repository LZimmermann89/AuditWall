/**
 * Hooks in `.claude/settings.json`. Form nach https://code.claude.com/docs/en/hooks;
 * wie eingetragen und entfernt wird, steht in `hook-settings.ts` (audit-store).
 */

import path from 'node:path';

import {
  hashHookEntries,
  hookEntries,
  hookSettingsPath,
  installHooks,
  type HookScope,
  type InstallHooksOptions,
  type InstallHooksResult,
} from '@auditwall/audit-store';

/**
 * Claude-Events, für die der Adapter Command-Hooks installiert.
 * Nur Events mit Beweiswert; reine Kontext-Events (PreCompact,
 * FileChanged, …) werden nicht instrumentiert. `ConfigChange` ist die letzte
 * Gelegenheit festzuhalten, dass jemand die Hooks abschaltet: Es feuert, bevor
 * Claude Code die geänderten Einstellungen lädt.
 */
export const AUDITWALL_HOOK_EVENTS = [
  'SessionStart',
  'UserPromptSubmit',
  'PreToolUse',
  'PermissionRequest',
  'PermissionDenied',
  'PostToolUse',
  'PostToolUseFailure',
  'MessageDisplay',
  'SubagentStart',
  'SubagentStop',
  'TaskCreated',
  'TaskCompleted',
  'Stop',
  'ConfigChange',
  'SessionEnd',
] as const;

/** Events, die einen Tool-`matcher` tragen (tool-bezogene Hooks). */
const TOOL_MATCHED_EVENTS: ReadonlySet<string> = new Set([
  'PreToolUse',
  'PostToolUse',
  'PostToolUseFailure',
  'PermissionRequest',
  'PermissionDenied',
]);

/**
 * Zeitgrenze für `SessionEnd` in Sekunden. Claude Code gibt diesem Ereignis sonst nur
 * 1,5 Sekunden. Eine lange Akte zu prüfen und zu versiegeln dauert länger, und bräche
 * der Hook dabei ab, bliebe sie offen.
 */
export const CLAUDE_SESSION_END_TIMEOUT_SEC = 30;

/**
 * Pfad der `settings.json`: `<home>/.claude` oder `<Projekt>/.claude`. Mit `configDir`
 * (Umgebungsvariable `CLAUDE_CONFIG_DIR`) liest Claude Code die Nutzerdatei von dort.
 */
export function resolveClaudeSettingsPath(
  scope: HookScope,
  opts: { home?: string; cwd?: string; configDir?: string } = {},
): string {
  if (scope === 'user' && opts.configDir !== undefined && opts.configDir !== '') {
    return path.join(opts.configDir, 'settings.json');
  }
  return hookSettingsPath(scope, opts, '.claude', 'settings.json');
}

/** Trägt die Hooks in die Einstellungen von Claude Code ein. */
export function installClaudeHooks(options: InstallHooksOptions): InstallHooksResult {
  return installHooks(
    {
      events: AUDITWALL_HOOK_EVENTS,
      matcher: (event) => (TOOL_MATCHED_EVENTS.has(event) ? '*' : undefined),
      timeouts: { SessionEnd: CLAUDE_SESSION_END_TIMEOUT_SEC },
    },
    options,
  );
}

/** Hash der eigenen Einträge für das Manifest (`hook_config_hash`). */
export function computeHookConfigHash(settings: unknown): string {
  return hashHookEntries(hookEntries(settings));
}
