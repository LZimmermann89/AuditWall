/**
 * Dispatcher der auditwall-CLI.
 *
 * `runCli` ist der testbare Kern: Er erhält argv (ohne node/script) und einen
 * Kontext (Umgebung, Ein-/Ausgabe) und liefert den Exit-Code zurück.
 * Der Binär-Einstieg (`bin.ts`) ist nur ein dünner Prozess-Wrapper.
 *
 * Exit-Codes: 0 = Erfolg · 1 = Prüfung fehlgeschlagen · 2 = Bedienungsfehler.
 */

import { parseArgs } from './args.js';
import { runDoctor } from './commands/doctor.js';
import { runExport } from './commands/export.js';
import { runHook } from './commands/hook.js';
import { runImportAider } from './commands/import-aider.js';
import { runIngest } from './commands/ingest.js';
import { runInstallAider, runUninstallAider } from './commands/install-aider.js';
import { HOOK_AGENTEN, runInstall, runUninstall } from './commands/install.js';
import { runPush } from './commands/push.js';
import { runReadiness } from './commands/readiness.js';
import { runReport } from './commands/report.js';
import { runTeam } from './commands/team.js';
import { runSelftest } from './commands/selftest.js';
import { runSessions } from './commands/sessions.js';
import { runVerify } from './commands/verify.js';
import { CliError, type CliContext } from './context.js';
import { commandHelp, generalHelp } from './help.js';
import { cliMeta } from './meta.js';

/** Erzeugt den Standard-Kontext aus dem laufenden Prozess. */
export function defaultContext(): CliContext {
  return {
    env: process.env,
    cwd: process.cwd(),
    out: (line) => process.stdout.write(`${line}\n`),
    err: (line) => process.stderr.write(`${line}\n`),
    readStdin: async () => {
      if (process.stdin.isTTY === true) {
        // Interaktives Terminal ohne Pipe: nicht blockieren.
        return '';
      }
      const teile: Buffer[] = [];
      for await (const chunk of process.stdin) {
        teile.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : (chunk as Buffer));
      }
      return Buffer.concat(teile).toString('utf8');
    },
  };
}

/**
 * Führt die CLI aus und liefert den Exit-Code.
 * Wirft nie — alle Fehler werden als deutsche Meldung auf stderr ausgegeben.
 */
export async function runCli(
  argv: readonly string[],
  ctxOverrides: Partial<CliContext> = {},
): Promise<number> {
  const ctx: CliContext = { ...defaultContext(), ...ctxOverrides };

  try {
    const erstes = argv[0];

    if (erstes === undefined || erstes === '--help' || erstes === '-h') {
      ctx.out(generalHelp());
      return 0;
    }
    if (erstes === '--version' || erstes === '-V') {
      ctx.out(`${cliMeta().name} ${cliMeta().version}`);
      return 0;
    }

    const rest = argv.slice(1);
    if (rest.includes('--help') || rest.includes('-h')) {
      ctx.out(commandHelp(erstes));
      return 0;
    }

    switch (erstes) {
      case 'help': {
        const args = parseArgs(rest, { maxPositionals: 1 });
        const befehl = args.positionals[0];
        ctx.out(befehl === undefined ? generalHelp() : commandHelp(befehl));
        return 0;
      }
      case 'ingest': {
        const args = parseArgs(rest, { options: ['workspace', 'session'] });
        return await runIngest(ctx, args);
      }
      case 'hook': {
        // --codex/--gemini: autoritatives Adapter-Signal (der jeweilige Installer
        // trägt es ein). Claude bleibt der Default. Aider hat KEINEN Hook.
        const args = parseArgs(rest, { options: ['workspace'], flags: ['codex', 'gemini'] });
        return await runHook(ctx, args);
      }
      case 'import-aider': {
        // Batch-Import von Aiders Analytics-JSONL (Aider hat keinen Command-Hook).
        const args = parseArgs(rest, { options: ['workspace'], maxPositionals: 1 });
        return await runImportAider(ctx, args);
      }
      case 'install': {
        const args = parseArgs(rest, {
          // `command` gilt für claude/codex/gemini; `analytics-log`/`llm-history`
          // nur für aider — unbenutzte Optionen bleiben je Ziel folgenlos.
          options: ['command', 'analytics-log', 'llm-history'],
          flags: ['user', 'project'],
          maxPositionals: 1,
        });
        const ziel = args.positionals[0];
        const agent = HOOK_AGENTEN.find((eintrag) => eintrag.ziel === ziel);
        if (agent !== undefined) {
          return runInstall(agent, ctx, args);
        }
        if (ziel === 'aider') {
          return runInstallAider(ctx, args);
        }
        throw new CliError(
          `Unbekanntes Installationsziel »${ziel ?? '(keins)'}«. Erwartet: »auditwall install claude«, ` +
            '»auditwall install codex«, »auditwall install gemini« oder »auditwall install aider«.',
        );
      }
      case 'uninstall': {
        const args = parseArgs(rest, { flags: ['user', 'project'], maxPositionals: 1 });
        const ziel = args.positionals[0];
        const agent = HOOK_AGENTEN.find((eintrag) => eintrag.ziel === ziel);
        if (agent !== undefined) {
          return runUninstall(agent, ctx, args);
        }
        if (ziel === 'aider') {
          return runUninstallAider(ctx, args);
        }
        throw new CliError(
          `Unbekanntes Deinstallationsziel »${ziel ?? '(keins)'}«. Erwartet: »auditwall uninstall claude«, ` +
            '»auditwall uninstall codex«, »auditwall uninstall gemini« oder »auditwall uninstall aider«.',
        );
      }
      case 'sessions': {
        const args = parseArgs(rest, { options: ['workspace'] });
        return runSessions(ctx, args);
      }
      case 'report': {
        const args = parseArgs(rest, { maxPositionals: 1 });
        return runReport(ctx, args);
      }
      case 'export': {
        const args = parseArgs(rest, {
          options: ['out'],
          flags: ['raw', 'confirm-raw', 'report', 'siem', 'dev-export'],
          maxPositionals: 1,
        });
        return runExport(ctx, args);
      }
      case 'push': {
        const args = parseArgs(rest, {
          options: ['session'],
          flags: ['all'],
          maxPositionals: 1,
        });
        return runPush(ctx, args);
      }
      case 'team': {
        const args = parseArgs(rest, { options: ['out', 'trust'], maxPositionals: 1 });
        return runTeam(ctx, args);
      }
      case 'readiness': {
        const args = parseArgs(rest, { options: ['out'], flags: ['html'], maxPositionals: 1 });
        return runReadiness(ctx, args);
      }
      case 'verify': {
        const args = parseArgs(rest, { options: ['pack', 'key'], maxPositionals: 1 });
        return runVerify(ctx, args);
      }
      case 'selftest': {
        const args = parseArgs(rest, { options: ['session'] });
        return runSelftest(ctx, args);
      }
      case 'doctor': {
        parseArgs(rest, {});
        return runDoctor(ctx);
      }
      default:
        throw new CliError(`Unbekannter Befehl »${erstes}«. Siehe »auditwall --help«.`);
    }
  } catch (fehler) {
    if (fehler instanceof CliError) {
      ctx.err(`Fehler: ${fehler.message}`);
      return fehler.exitCode;
    }
    const meldung = fehler instanceof Error ? fehler.message : String(fehler);
    ctx.err(`Fehler: ${meldung}`);
    return 2;
  }
}
