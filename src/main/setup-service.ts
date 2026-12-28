/**
 * Kern der PRIVILEGIERTEN Setup-IPC — ohne
 * Electron-Import, damit die komplette Vertrauensgrenze unter vitest ohne ein
 * Electron-Fenster testbar ist. Der Electron-seitige Registrar
 * (`setup-register.ts`) und der reine Dispatcher (`setup-dispatch.ts`) rufen
 * ausschließlich diese Funktionen auf.
 *
 * SICHERHEITSREGEL (zentral): Der Wizard darf den Hook installieren = die
 * App SCHREIBT in `~/.claude/settings.json` bzw. `<repo>/.claude/settings.json`
 * (analog `.codex/hooks.json`). Das ist eine ENG BEGRENZTE Ausnahme
 * vom Audit-Root-Containment. Regeln (hier durchgesetzt):
 *   (a) Der Renderer liefert NUR `{ adapter, scope, enabled }` bzw. `{ mode }`
 *       (Zod-validiert im Dispatcher) — KEINEN Pfad, KEIN Kommando.
 *   (b) Der Ziel-Pfad wird AUSSCHLIESSLICH aus dem im Main fixierten
 *       {@link SetupContext} (home/cwd) über die bestehenden `resolve…Path`-
 *       Helfer bestimmt — NIE aus Renderer-Eingaben.
 *   (c) Das einzutragende Hook-KOMMANDO wird im Main fest berechnet (absoluter
 *       node-Aufruf des gebündelten `hooks/auditwall-hook.mjs`; für Codex mit
 *       `--codex`) — NIE vom Renderer geliefert.
 *   (d) Es werden die BESTEHENDEN Installer wiederverwendet (Merge statt
 *       Überschreiben, Backup, idempotent, rückstandsfrei deinstallierbar).
 *   (e) Fehler werden als harmlose typisierte Ergebnisse zurückgegeben — die
 *       Neutralisierung übernimmt der Dispatcher (kein Stacktrace/Pfad-Leak).
 */

import { existsSync } from 'node:fs';
import path from 'node:path';

import {
  DEFAULT_REDACTION_MODE,
  SCHEMA_VERSION,
  configDir,
  listSessions,
  loadConfig,
  ordnerAnlegen,
  selftestOutcome,
  uninstallHooks,
  writeDateiSicher,
} from '@auditwall/audit-store';
import { installClaudeHooks, resolveClaudeSettingsPath } from '@auditwall/claude-adapter';
import { installCodexHooks, resolveCodexHooksPath } from '@auditwall/codex-adapter';

import type {
  AdapterInstallStatus,
  RedactionMode,
  SetAdapterEnabledInput,
  SetRedactionInput,
  SetRedactionResult,
  SetupSelftestResult,
  SetupStatus,
} from '../shared/types.js';
import { selbsttestLabel } from '../shared/selbsttest.js';
import { runSelftestNow } from './audit-service.js';
import { buildHookCommand, hookHindernis, type HookGrundlage } from './hook-command.js';
import { hookEintrag, type HookEintrag } from './hook-status.js';
import { assertInsideRoot } from './path-guard.js';

/**
 * Im Main-Prozess fixierter Kontext der Setup-IPC. Alle sicherheitsrelevanten
 * Werte (Ziel-Basisverzeichnisse, Node, Hook-Skript) bestimmt `main.ts`, NIE
 * eine Eingabe des Renderers.
 */
export interface SetupContext extends HookGrundlage {
  /** Audit-Wurzelordner (resolveAuditRoot). */
  root: string;
  /** Home-Verzeichnis für den User-Scope (os.homedir()). */
  home: string;
  /** Projektverzeichnis für den Projekt-Scope (process.cwd()). */
  cwd: string;
  /** Eigener Ordner für Codex (`CODEX_HOME`), sonst gilt `<home>/.codex`. */
  codexHome?: string | undefined;
}

/** Das im Main berechnete Claude-Hook-Kommando (absolut, ohne PATH-Abhängigkeit). */
export function claudeHookCommand(ctx: SetupContext): string {
  return buildHookCommand(ctx, false);
}

/** Das im Main berechnete Codex-Hook-Kommando (absolut, mit `--codex`). */
export function codexHookCommand(ctx: SetupContext): string {
  return buildHookCommand(ctx, true);
}

/** Claude-Settings-Pfad für einen Scope — ausschließlich aus dem Main-Kontext. */
function claudeSettingsPath(ctx: SetupContext, scope: 'user' | 'project'): string {
  return scope === 'user'
    ? resolveClaudeSettingsPath('user', { home: ctx.home })
    : resolveClaudeSettingsPath('project', { cwd: ctx.cwd });
}

/** Codex-hooks.json-Pfad für einen Scope — ausschließlich aus dem Main-Kontext. */
function codexHooksPath(ctx: SetupContext, scope: 'user' | 'project'): string {
  return scope === 'user'
    ? resolveCodexHooksPath('user', { home: ctx.home, codexHome: ctx.codexHome })
    : resolveCodexHooksPath('project', { cwd: ctx.cwd });
}

/** Fasst die Einträge für alle Projekte und für dieses Projekt zusammen. */
function adapterStatus(user: HookEintrag, project: HookEintrag): AdapterInstallStatus {
  return {
    installedUser: user.installed,
    installedProject: project.installed,
    brokenUser: user.broken,
    brokenProject: project.broken,
  };
}

/** Pfad für die Anzeige: Das Home-Verzeichnis steht als `~`, der Benutzername bleibt weg. */
function anzeigePfad(pfad: string, home: string): string {
  return pfad.startsWith(home + path.sep) ? `~${pfad.slice(home.length)}` : pfad;
}

/** Aktiver Redaktionsmodus aus der Konfiguration (fail-safe: Default, kein Schreiben). */
function leseRedaktionsmodus(root: string): RedactionMode {
  try {
    return loadConfig(root).redaction_mode;
  } catch {
    return DEFAULT_REDACTION_MODE;
  }
}

/** Letzter in einem Manifest verankerter Netzwerk-Selbsttest (oder null). */
function letzterSelbsttest(root: string): SetupStatus['lastSelftest'] {
  let letzter: SetupStatus['lastSelftest'] = null;
  for (const s of listSessions(root)) {
    const st = s.manifest?.network_selftest;
    if (st != null && (letzter === null || st.ran_at > letzter.ranAt)) {
      letzter = { ranAt: st.ran_at, outcome: selftestOutcome(st) };
    }
  }
  return letzter;
}

/**
 * Liest den vollständigen Setup-Status. `auditRoot` ist nur der
 * Basisname des Audit-Ordners (kein absoluter Pfad-Leak).
 */
export function getSetupStatus(ctx: SetupContext): SetupStatus {
  const dir = configDir(ctx.root);
  const keysPresent =
    existsSync(path.join(dir, 'public-key.pem')) && existsSync(path.join(dir, 'private-key.pem'));

  return {
    auditRoot: path.basename(ctx.root),
    keysPresent,
    claude: adapterStatus(
      hookEintrag(claudeSettingsPath(ctx, 'user')),
      hookEintrag(claudeSettingsPath(ctx, 'project')),
    ),
    codex: adapterStatus(
      hookEintrag(codexHooksPath(ctx, 'user')),
      hookEintrag(codexHooksPath(ctx, 'project')),
    ),
    hookNode: ctx.nodePath === null ? null : anzeigePfad(ctx.nodePath, ctx.home),
    hookHindernis: hookHindernis(ctx),
    lastSelftest: letzterSelbsttest(ctx.root),
    redactionMode: leseRedaktionsmodus(ctx.root),
  };
}

/**
 * Schaltet einen Adapter in einem Scope ein/aus (bestehende Merge-/Backup-/
 * idempotente Installer). Ziel-Pfad UND Hook-Kommando kommen ausschließlich aus
 * dem im Main fixierten {@link SetupContext} — der `input` trägt weder
 * Pfad noch Kommando. Liefert den neuen Setup-Status.
 *
 * Wirft bei kaputter Zieldatei (die Installer verändern sie dann NICHT); der
 * Dispatcher neutralisiert die Ausnahme zu einem harmlosen typisierten Fehler.
 */
export function setAdapterEnabled(ctx: SetupContext, input: SetAdapterEnabledInput): SetupStatus {
  const claude = input.adapter === 'claude';
  const settingsPath = claude
    ? claudeSettingsPath(ctx, input.scope)
    : codexHooksPath(ctx, input.scope);
  if (!input.enabled) uninstallHooks({ settingsPath });
  else if (claude) installClaudeHooks({ settingsPath, command: claudeHookCommand(ctx) });
  else installCodexHooks({ settingsPath, command: codexHookCommand(ctx) });
  return getSetupStatus(ctx);
}

/** Verdichtet den Netzwerk-Selbsttest (Logik aus commands/selftest, wiederverwendet). */
export function runSetupSelftest(): SetupSelftestResult {
  const ergebnis = runSelftestNow();
  const details = ergebnis.checks
    .filter((c) => c.id !== 'manuelle-pruefwege')
    .map((c) => `${c.titel}: ${selbsttestLabel(c.status)}`)
    .join('; ');
  return { outcome: ergebnis.outcome, ranAt: ergebnis.ranAt, details };
}

const REDAKTION_HINWEIS: Record<1 | 2, string> = {
  1: 'Redaktionsmodus 1 (Minimal: nur Metadaten) gesetzt.',
  2: 'Redaktionsmodus 2 (Standard: Inhalte redigiert) gesetzt.',
};

/**
 * Setzt den Redaktionsmodus contained in `<root>/.auditwall/config.json`
 * (bestehende Felder wie `workspace_default` bleiben erhalten). Modus 3
 * (Vollbeleg) verlangt eine lokale Passphrase/Vault-Vorbereitung und wird
 * nicht über den Wizard aktiviert — dann bleibt der bisherige (Default-)
 * Modus wirksam und das Ergebnis kennzeichnet dies ehrlich.
 */
export function setRedactionMode(ctx: SetupContext, input: SetRedactionInput): SetRedactionResult {
  if (input.mode === 3) {
    return {
      applied: false,
      requiresOutOfBand: true,
      effectiveMode: leseRedaktionsmodus(ctx.root),
      hinweis:
        'Modus 3 (Vollbeleg) wird nicht über den Wizard aktiviert: er verlangt eine lokale ' +
        'Passphrase zur Verschlüsselung des Rohdaten-Tresors und muss außerhalb des Wizards ' +
        'eingerichtet werden. Der bisherige Redaktionsmodus bleibt unverändert.',
      status: getSetupStatus(ctx),
    };
  }

  const dir = configDir(ctx.root);
  ordnerAnlegen(dir);
  // Containment: die .auditwall-Konfiguration liegt INNERHALB des Audit-Roots.
  assertInsideRoot(dir, ctx.root);

  let current;
  try {
    current = loadConfig(ctx.root);
  } catch {
    current = {
      schema_version: SCHEMA_VERSION,
      redaction_mode: DEFAULT_REDACTION_MODE,
      workspace_default: 'default',
    };
  }
  const next = { ...current, redaction_mode: input.mode };
  writeDateiSicher(path.join(dir, 'config.json'), `${JSON.stringify(next, null, 2)}\n`);

  return {
    applied: true,
    requiresOutOfBand: false,
    effectiveMode: input.mode,
    hinweis: REDAKTION_HINWEIS[input.mode],
    status: getSetupStatus(ctx),
  };
}
