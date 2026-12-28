/**
 * `auditwall install aider [--user|--project] [--analytics-log <pfad>] [--llm-history <pfad>]`
 * `auditwall uninstall aider [--user|--project]`
 *
 * Verdrahtet die AuditWall-Erfassung in Aiders `.aider.conf.yml` bzw. entfernt
 * sie wieder — über den Config-Installer aus @auditwall/aider-adapter.
 *
 * ABWEICHUNG VOM HOOK-MUSTER: Aider hat KEINEN
 * Command-Hook-/Lifecycle-Mechanismus — es gibt daher (anders als bei Claude/Codex/
 * Gemini) KEIN »auditwall hook --aider«. Statt einen Hook einzutragen, setzt der
 * Installer Aiders belegte Config-Flags:
 *   - analytics-log:  <base>/.auditwall/aider-analytics.jsonl  (strukturierte Echtzeit-Events, Primärquelle)
 *   - analytics:      false                                     (Aiders REMOTE-Analytics AUS — kein PostHog/Mixpanel)
 *   - llm-history-file: <base>/.auditwall/aider-llm.history     (voller lokaler LLM-Dialog als Inhaltsquelle)
 *
 * Beleg, dass analytics-log OHNE Remote-Opt-in nur lokal schreibt: aider/analytics.py
 * schreibt, sobald `self.logfile` gesetzt ist — unabhängig von `analytics: false`.
 * Die so entstehende JSONL wird anschließend mit »auditwall import-aider« in die
 * geteilte Ingest-Pipeline eingespeist.
 *
 * Scope:
 *   --user     → <home>/.aider.conf.yml  (Standard), Datenpfade unter <home>/.auditwall/
 *   --project  → <cwd>/.aider.conf.yml,               Datenpfade unter <cwd>/.auditwall/
 *
 * Kernprinzipien wie beim Codex-/Gemini-Installer: MERGEN (fremde Zeilen bleiben),
 * BACKUP vor jeder Änderung, IDEMPOTENT, RÜCKSTANDSFREI deinstallierbar.
 *
 * Alles vollständig lokal: keine Datenübertragung.
 */

import path from 'node:path';

import {
  AiderConfigInstallerError,
  installAiderConfig,
  resolveAiderConfigPath,
  uninstallAiderConfig,
  type AiderConfigScope,
} from '@auditwall/aider-adapter';

import type { ParsedArgs } from '../args.js';
import { CliError, homeFromEnv, type CliContext } from '../context.js';

/** Standard-Dateiname der Analytics-JSONL unterhalb von `<base>/.auditwall/`. */
export const DEFAULT_AIDER_ANALYTICS_FILE = 'aider-analytics.jsonl';
/** Standard-Dateiname der LLM-History unterhalb von `<base>/.auditwall/`. */
export const DEFAULT_AIDER_LLM_HISTORY_FILE = 'aider-llm.history';

/** Ermittelt den Scope aus den Flags (`--user` Default, `--project` optional). */
function resolveScope(args: ParsedArgs): AiderConfigScope {
  const user = args.flags.has('user');
  const project = args.flags.has('project');
  if (user && project) {
    throw new CliError('Bitte nur EINEN Scope angeben: entweder --user oder --project.');
  }
  return project ? 'project' : 'user';
}

/** Basisverzeichnis des Scopes: Home (user) bzw. Arbeitsverzeichnis (project). */
function baseDirFor(scope: AiderConfigScope, ctx: CliContext): string {
  if (scope === 'user') {
    const home = homeFromEnv(ctx.env);
    if (home === undefined) {
      throw new CliError(
        'Kein Home-Verzeichnis gefunden (HOME/USERPROFILE nicht gesetzt). Für den ' +
          'Projekt-Scope stattdessen »--project« verwenden.',
      );
    }
    return home;
  }
  return ctx.cwd;
}

const SCOPE_LABEL: Record<AiderConfigScope, string> = {
  user: 'User-Scope (global, ~/.aider.conf.yml)',
  project: 'Projekt-Scope (<Arbeitsverzeichnis>/.aider.conf.yml)',
};

/** Hinweis auf die Aider-Erfassungsgrenzen. */
const AIDER_COVERAGE_NOTE =
  'Hinweis zum Erfassungsgrad: Aider hat KEINEN Command-Hook. AuditWall liest deshalb ' +
  'die Analytics-JSONL. Darin stehen NUR Modell/Token/Kosten/edit_format/Flags/exit-Grund, ' +
  'also KEIN Prompt-Text, KEINE LLM-Antwort, KEIN Shell-Command und KEIN Diff. Aiders ' +
  'REMOTE-Analytics ist über analytics: false ausgeschaltet (nur lokale JSONL). Lies die ' +
  'JSONL anschließend mit »auditwall import-aider <datei.jsonl>« in die Audit-Akte ein.';

/** Führt `auditwall install aider` aus. Liefert den Exit-Code. */
export function runInstallAider(ctx: CliContext, args: ParsedArgs): number {
  const scope = resolveScope(args);
  const base = baseDirFor(scope, ctx);
  const configPath = resolveAiderConfigPath(scope, { home: base, cwd: base });

  const analyticsLogPath =
    args.options['analytics-log'] ?? path.join(base, '.auditwall', DEFAULT_AIDER_ANALYTICS_FILE);
  const llmHistoryPath =
    args.options['llm-history'] ?? path.join(base, '.auditwall', DEFAULT_AIDER_LLM_HISTORY_FILE);

  let ergebnis;
  try {
    ergebnis = installAiderConfig({ configPath, analyticsLogPath, llmHistoryPath });
  } catch (fehler) {
    if (fehler instanceof AiderConfigInstallerError) {
      throw new CliError(fehler.message);
    }
    throw fehler;
  }

  ctx.out('AuditWall: Aider-Konfiguration einrichten');
  ctx.out('');
  ctx.out(`Scope:           ${SCOPE_LABEL[scope]}`);
  ctx.out(`.aider.conf.yml: ${ergebnis.configPath}`);
  ctx.out(`analytics-log:   ${analyticsLogPath}`);
  ctx.out(`analytics:       false  (Aiders Remote-Analytics ausgeschaltet)`);
  ctx.out(`llm-history:     ${llmHistoryPath}`);
  ctx.out('');

  if (!ergebnis.changed) {
    ctx.out(
      'Die AuditWall-Konfiguration ist bereits vollständig eingetragen, es wurde nichts ' +
        'geändert. Der verwaltete Block wird nie dupliziert.',
    );
    ctx.out('');
    ctx.out(AIDER_COVERAGE_NOTE);
    return 0;
  }

  if (ergebnis.created) {
    ctx.out('Neue .aider.conf.yml angelegt (es gab noch keine).');
  } else if (ergebnis.backupPath !== null) {
    ctx.out(`Backup der Vorversion: ${ergebnis.backupPath}`);
  }
  if (ergebnis.conflictingKeys.length > 0) {
    ctx.out('');
    ctx.out(
      `Achtung: Diese verwalteten Keys sind AUSSERHALB des AuditWall-Blocks bereits gesetzt ` +
        `und bleiben unangetastet: ${ergebnis.conflictingKeys.join(', ')}. YAML nimmt bei ` +
        'Doppelung den zuletzt geschriebenen Wert, und der AuditWall-Block steht danach. Prüf das bitte.',
    );
  }
  ctx.out('');
  ctx.out(AIDER_COVERAGE_NOTE);
  ctx.out('');
  ctx.out(
    'Fertig. Die nächste Aider-Session in diesem Scope schreibt die Analytics-JSONL lokal. ' +
      'Entfernen mit »auditwall uninstall aider«.',
  );
  return 0;
}

/** Führt `auditwall uninstall aider` aus. Liefert den Exit-Code. */
export function runUninstallAider(ctx: CliContext, args: ParsedArgs): number {
  const scope = resolveScope(args);
  const base = baseDirFor(scope, ctx);
  const configPath = resolveAiderConfigPath(scope, { home: base, cwd: base });

  let ergebnis;
  try {
    ergebnis = uninstallAiderConfig({ configPath });
  } catch (fehler) {
    if (fehler instanceof AiderConfigInstallerError) {
      throw new CliError(fehler.message);
    }
    throw fehler;
  }

  ctx.out('AuditWall: Aider-Konfiguration entfernen');
  ctx.out('');
  ctx.out(`Scope:           ${SCOPE_LABEL[scope]}`);
  ctx.out(`.aider.conf.yml: ${ergebnis.configPath}`);
  ctx.out('');

  if (!ergebnis.existed) {
    ctx.out('Keine .aider.conf.yml vorhanden, es war nichts zu entfernen.');
    return 0;
  }
  if (!ergebnis.changed) {
    ctx.out(
      'Kein AuditWall-Block gefunden, es wurde nichts geändert. Fremde Zeilen und übrige ' +
        'Einstellungen bleiben unangetastet.',
    );
    return 0;
  }

  if (ergebnis.backupPath !== null) {
    ctx.out(`Backup der Vorversion: ${ergebnis.backupPath}`);
  }
  ctx.out('');
  ctx.out(
    'Rückstandsfrei entfernt: nur der verwaltete AuditWall-Block wurde gelöscht, fremde ' +
      'Zeilen und Kommentare bleiben erhalten.',
  );
  return 0;
}
