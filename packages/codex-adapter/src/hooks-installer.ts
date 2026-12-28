/**
 * Hooks in `.codex/hooks.json`.
 *
 * Form nach https://developers.openai.com/codex/hooks (Abschnitt „Config shape“),
 * nachgeprüft am 26.12.2026 mit Codex CLI 0.172.0: Jedes Ereignis trägt eine Liste
 * von Gruppen, jede Gruppe ihre Hooks. Einträge ohne Gruppe liest Codex als leere
 * Gruppe und führt sie ohne Meldung nie aus. Fassungen bis 1.0.0 haben so geschrieben;
 * das Eintragen ersetzt sie durch wirksame.
 *
 * Ein neuer oder geänderter Hook läuft erst, wenn der Nutzer ihm in Codex mit
 * `/hooks` vertraut hat. Das kann und soll AuditWall nicht umgehen.
 *
 * Wie eingetragen und entfernt wird, steht in `hook-settings.ts` (audit-store).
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

/** Codex-Ereignisse, für die der Adapter Hooks installiert (Abbildung: normalize.ts). */
export const CODEX_HOOK_EVENTS = [
  'SessionStart',
  'UserPromptSubmit',
  'PreToolUse',
  'PermissionRequest',
  'PostToolUse',
  'SubagentStart',
  'SubagentStop',
  'Stop',
  'SessionEnd',
] as const;

/**
 * Zeitgrenze für `SessionEnd` in Sekunden. Codex gibt diesem Ereignis sonst nur eine
 * Sekunde und erlaubt höchstens drei; das Abschließen der Akte braucht den Spielraum.
 */
export const CODEX_SESSION_END_TIMEOUT_SEC = 3;

/**
 * Pfad der `hooks.json`: `<home>/.codex` oder `<Projekt>/.codex`. Mit `codexHome`
 * (Umgebungsvariable `CODEX_HOME`) liest Codex die Nutzerdatei von dort.
 */
export function resolveCodexHooksPath(
  scope: HookScope,
  opts: { home?: string; cwd?: string; codexHome?: string | undefined } = {},
): string {
  if (scope === 'user' && opts.codexHome !== undefined && opts.codexHome.trim() !== '') {
    return path.join(opts.codexHome, 'hooks.json');
  }
  return hookSettingsPath(scope, opts, '.codex', 'hooks.json');
}

/** Trägt die Hooks in die `hooks.json` von Codex ein. */
export function installCodexHooks(options: InstallHooksOptions): InstallHooksResult {
  return installHooks(
    { events: CODEX_HOOK_EVENTS, timeouts: { SessionEnd: CODEX_SESSION_END_TIMEOUT_SEC } },
    options,
  );
}

/** Hash der eigenen Einträge für das Manifest (`hook_config_hash`). */
export function computeCodexHookConfigHash(root: unknown): string {
  const entries = hookEntries(root).map(({ event, type, command }) => ({ event, type, command }));
  return hashHookEntries(entries, 'codex');
}
