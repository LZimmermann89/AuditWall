/**
 * Hooks in `.gemini/settings.json` (Gemini CLI, von Haus aus aktiv ab v0.26.0).
 *
 * Form nach https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/reference.md:
 * wie bei Claude Code, am Hook zusätzlich `name` und `timeout` in Millisekunden
 * (Vorgabe 60000). Der `matcher` ist bei Werkzeugen ein regulärer Ausdruck.
 *
 * Wie eingetragen und entfernt wird, steht in `hook-settings.ts` (audit-store).
 */

import {
  hashHookEntries,
  hookEntries,
  hookSettingsPath,
  installHooks,
  type HookScope,
  type InstallHooksOptions,
  type InstallHooksResult,
} from '@auditwall/audit-store';

/** Zeitgrenze in Millisekunden. Gemini CLI wartet auf jeden Hook, deshalb kurz. */
export const GEMINI_HOOK_TIMEOUT_MS = 5000;

/**
 * Ereignisse, die der Adapter abbildet (normalize.ts). Hooks um den Modellaufruf
 * (BeforeModel, AfterModel, BeforeToolSelection) trägt er nicht ein.
 */
export const GEMINI_HOOK_EVENTS = [
  'SessionStart',
  'BeforeAgent',
  'AfterAgent',
  'BeforeTool',
  'AfterTool',
  'SessionEnd',
] as const;

/** Pfad der `settings.json`: `<home>/.gemini` oder `<Projekt>/.gemini`. */
export function resolveGeminiSettingsPath(
  scope: HookScope,
  opts: { home?: string; cwd?: string } = {},
): string {
  return hookSettingsPath(scope, opts, '.gemini', 'settings.json');
}

/** Trägt die Hooks in die Einstellungen von Gemini CLI ein. */
export function installGeminiHooks(options: InstallHooksOptions): InstallHooksResult {
  return installHooks(
    {
      events: GEMINI_HOOK_EVENTS,
      matcher: () => '.*',
      name: 'auditwall',
      timeouts: Object.fromEntries(
        GEMINI_HOOK_EVENTS.map((event) => [event, GEMINI_HOOK_TIMEOUT_MS]),
      ),
    },
    options,
  );
}

/** Hash der eigenen Einträge für das Manifest (`hook_config_hash`). */
export function computeGeminiHookConfigHash(settings: unknown): string {
  return hashHookEntries(hookEntries(settings), 'gemini-cli');
}
