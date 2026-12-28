/**
 * hooks-installer.ts — Installer für die Aider-Konfiguration `.aider.conf.yml`.
 *
 * ABWEICHUNG VOM CODEX-/CLAUDE-MUSTER:
 * Aider hat KEINEN Command-Hook-/Lifecycle-Mechanismus und keine hooks.json/
 * settings-Hook-Sektion (Feature-Requests belegen die Lücke: #2045 pre/post-prompt
 * hooks ist CLOSED/unimplementiert, #1814 Plugin-Architektur ist OPEN/
 * unimplementiert). Es gibt daher NICHTS, worin sich ein „Hook" eintragen ließe.
 * Statt einen Hook einzutragen, verdrahtet dieser Installer die Erfassung über die
 * BELEGTEN Config-Flags von Aider (source: aider/website/docs/config/options.md):
 *
 *   analytics-log:     <cwd>/.auditwall/aider-analytics.jsonl   # strukturierte Echtzeit-Events (Primärquelle)
 *   analytics:         false                                     # Remote (PostHog/Mixpanel) aus; die JSONL wird trotzdem lokal geschrieben
 *   llm-history-file:  <cwd>/.auditwall/aider-llm.history        # Inhaltsquelle: voller LLM-Dialog
 *
 * Beleg, dass `analytics-log` OHNE Remote-Opt-in offline schreibt: aider/analytics.py
 * schreibt, sobald `self.logfile` gesetzt ist (`if not self.mp and not self.ph and
 * not self.logfile: return`) — unabhängig von `analytics: false`.
 *
 * `.aider.conf.yml` ist eine FLACHE YAML-Zuordnung `option: wert` (aider durchsucht
 * Home, Git-Wurzel und cwd; source: aider/website/docs/config/aider_conf.md). AuditWall
 * bringt keinen YAML-Parser mit, deshalb verwaltet dieser Installer einen klar
 * markierten Block:
 *
 *   # >>> auditwall:aider BEGIN — automatisch verwaltet, nicht editieren
 *   analytics-log: "…"
 *   analytics: false
 *   llm-history-file: "…"
 *   # <<< auditwall:aider END
 *
 * Kernprinzipien (wie beim Codex-Installer):
 *   - MERGEN statt Überschreiben: fremde Zeilen/Kommentare/Keys bleiben unangetastet.
 *   - BACKUP vor jeder Änderung: `.aider.conf.yml.auditwall-backup-<ts>`.
 *   - IDEMPOTENT: ein bereits vorhandener, identischer Block wird erkannt (changed=false).
 *   - RÜCKSTANDSFREI deinstallierbar: `uninstall` entfernt exakt den markierten Block
 *     (inkl. einer unmittelbar davor eingefügten Leerzeile).
 *   - ROBUST: fehlt die Datei, wird sie angelegt.
 *
 * Werte werden als YAML-Doppelquote-Skalare (JSON.stringify) geschrieben, damit
 * Pfade mit Sonderzeichen/Leerzeichen gültig bleiben; `analytics: false` bleibt ein
 * echter Boolean. Der Installer erkennt zusätzlich FREMDE Vorkommen der verwalteten
 * Keys AUSSERHALB des Blocks und meldet sie (`conflictingKeys`), statt sie
 * stillschweigend zu duplizieren.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import { backupSettingsFile } from '@auditwall/audit-store';

/** Auswahl des Installations-Scopes. */
export type AiderConfigScope = 'user' | 'project';

/** Standard-Marker zur Erkennung des auditwall-verwalteten Blocks. */
export const DEFAULT_AIDER_MARKER = 'auditwall';

/** Die Aider-Config-Keys, die der Adapter verwaltet (belegte Flags). */
export const AIDER_MANAGED_KEYS = ['analytics-log', 'analytics', 'llm-history-file'] as const;

/** Fehler der Installer-Logik (deutsche Meldung). */
export class AiderConfigInstallerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AiderConfigInstallerError';
  }
}

/** Marker-Zeilen des verwalteten Blocks (abhängig vom frei wählbaren Marker). */
export function aiderBlockMarkers(marker: string = DEFAULT_AIDER_MARKER): {
  begin: string;
  end: string;
} {
  return {
    begin: `# >>> ${marker}:aider BEGIN — automatisch verwaltet, nicht editieren`,
    end: `# <<< ${marker}:aider END`,
  };
}

/** Optionen für {@link installAiderConfig}. */
export interface InstallAiderConfigOptions {
  /** Zielpfad der `.aider.conf.yml` (z. B. via {@link resolveAiderConfigPath}). */
  configPath: string;
  /** Pfad der Analytics-JSONL (Primärquelle) — Pflicht. */
  analyticsLogPath: string;
  /** Pfad der LLM-History-Datei (Inhaltsquelle) — optional. */
  llmHistoryPath?: string;
  /** Marker (Default: {@link DEFAULT_AIDER_MARKER}). */
  marker?: string;
  /** Zeitpunkt für den Backup-Namen (Default: jetzt). */
  now?: Date;
}

/** Ergebnis von {@link installAiderConfig}. */
export interface InstallAiderConfigResult {
  configPath: string;
  /** true, wenn die Datei in diesem Aufruf neu angelegt wurde. */
  created: boolean;
  /** true, wenn die Datei tatsächlich geschrieben wurde. */
  changed: boolean;
  /** Pfad des angelegten Backups (null, wenn nichts geändert oder Datei neu). */
  backupPath: string | null;
  /** Der geschriebene verwaltete Block (Zeilen). */
  block: string[];
  /**
   * Verwaltete Keys, die AUSSERHALB des Blocks bereits (fremd) gesetzt sind. Der
   * Installer lässt sie unangetastet; YAML nimmt bei Doppelung den zuletzt
   * geschriebenen Wert (unser Block steht danach), doch der Konflikt wird ehrlich
   * gemeldet, damit die Doku/CLI darauf hinweisen kann.
   */
  conflictingKeys: string[];
}

/** Optionen für {@link uninstallAiderConfig}. */
export interface UninstallAiderConfigOptions {
  configPath: string;
  marker?: string;
  now?: Date;
}

/** Ergebnis von {@link uninstallAiderConfig}. */
export interface UninstallAiderConfigResult {
  configPath: string;
  /** true, wenn eine Datei existierte. */
  existed: boolean;
  /** true, wenn tatsächlich ein Block entfernt und geschrieben wurde. */
  changed: boolean;
  backupPath: string | null;
}

/**
 * Ermittelt den Pfad der `.aider.conf.yml` für den gewählten Scope:
 *   - `user`    → `<home>/.aider.conf.yml`
 *   - `project` → `<cwd>/.aider.conf.yml`
 *
 * (Aider durchsucht Home, Git-Wurzel und cwd; wir bedienen die beiden gängigen
 * Scopes. Source: aider/website/docs/config/aider_conf.md.)
 */
export function resolveAiderConfigPath(
  scope: AiderConfigScope,
  opts: { home?: string; cwd?: string } = {},
): string {
  const base = scope === 'user' ? (opts.home ?? '') : (opts.cwd ?? '');
  if (base === '') {
    throw new AiderConfigInstallerError(
      scope === 'user'
        ? 'Home-Verzeichnis für den User-Scope wurde nicht angegeben.'
        : 'Projektverzeichnis für den Projekt-Scope wurde nicht angegeben.',
    );
  }
  return path.join(base, '.aider.conf.yml');
}

/** Ein YAML-Doppelquote-Skalar (gültig für Pfade mit Sonderzeichen). */
function yamlQuote(value: string): string {
  return JSON.stringify(value);
}

/** Baut die Zeilen des verwalteten Blocks deterministisch. */
export function buildAiderBlock(options: {
  analyticsLogPath: string;
  llmHistoryPath?: string;
  marker?: string;
}): string[] {
  const { begin, end } = aiderBlockMarkers(options.marker ?? DEFAULT_AIDER_MARKER);
  const lines: string[] = [begin];
  lines.push(`analytics-log: ${yamlQuote(options.analyticsLogPath)}`);
  lines.push('analytics: false');
  if (options.llmHistoryPath !== undefined) {
    lines.push(`llm-history-file: ${yamlQuote(options.llmHistoryPath)}`);
  }
  lines.push(end);
  return lines;
}

/**
 * Findet alle verwalteten Blöcke (inklusive Marker) als Zeilenbereiche [start,end].
 * Robuster als eine einfache Suche: erkennt mehrere (pathologische) Blöcke.
 */
function findManagedBlocks(lines: string[], marker: string): [number, number][] {
  const { begin, end } = aiderBlockMarkers(marker);
  const ranges: [number, number][] = [];
  let start = -1;
  for (let i = 0; i < lines.length; i += 1) {
    const t = (lines[i] ?? '').trim();
    if (t === begin.trim()) {
      start = i;
      continue;
    }
    if (t === end.trim() && start !== -1) {
      ranges.push([start, i]);
      start = -1;
    }
  }
  return ranges;
}

/** Regex, das eine flache YAML-Top-Level-Key-Zeile für einen der Keys matcht. */
function managedKeyLineRegex(key: string): RegExp {
  const escaped = key.replaceAll(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // Top-Level: keine Einrückung; erlaubt optionales führendes Whitespace nur als 0.
  return new RegExp(`^${escaped}\\s*:`);
}

/** Sammelt verwaltete Keys, die AUSSERHALB der Blockbereiche gesetzt sind. */
function findConflictingKeys(
  lines: string[],
  blocks: [number, number][],
  keys: readonly string[],
): string[] {
  const inBlock = (i: number): boolean => blocks.some(([s, e]) => i >= s && i <= e);
  const found = new Set<string>();
  for (let i = 0; i < lines.length; i += 1) {
    if (inBlock(i)) {
      continue;
    }
    const line = lines[i] ?? '';
    for (const key of keys) {
      if (managedKeyLineRegex(key).test(line)) {
        found.add(key);
      }
    }
  }
  return [...found];
}

/** Rendert Zeilen zu einem Text mit genau EINEM abschließenden Newline. */
function render(lines: string[]): string {
  const copy = [...lines];
  while (copy.length > 0 && (copy[copy.length - 1] ?? '').trim() === '') {
    copy.pop();
  }
  return copy.length === 0 ? '' : `${copy.join('\n')}\n`;
}

function readConfigFile(configPath: string): { text: string; existed: boolean } {
  if (!existsSync(configPath)) {
    return { text: '', existed: false };
  }
  try {
    return { text: readFileSync(configPath, 'utf8'), existed: true };
  } catch (fehler) {
    throw new AiderConfigInstallerError(
      `.aider.conf.yml ${configPath} konnte nicht gelesen werden: ${String(fehler)}`,
    );
  }
}

function writeConfigFile(configPath: string, text: string): void {
  mkdirSync(path.dirname(configPath), { recursive: true });
  writeFileSync(configPath, text, 'utf8');
}

/**
 * Installiert den verwalteten Aider-Config-Block (Merge, Backup, Idempotenz).
 * Bestehende Zeilen/Kommentare/Keys bleiben erhalten; ein bereits vorhandener
 * Block wird an SEINER Position ersetzt (positions-stabil → idempotent).
 */
export function installAiderConfig(options: InstallAiderConfigOptions): InstallAiderConfigResult {
  const marker = options.marker ?? DEFAULT_AIDER_MARKER;
  const now = options.now ?? new Date();

  if (options.analyticsLogPath.trim() === '') {
    throw new AiderConfigInstallerError(
      'Für die Installation wird ein nicht-leerer analytics-log-Pfad benötigt (die Primärquelle ' +
        'der strukturierten Echtzeit-Events).',
    );
  }

  const { text: original, existed } = readConfigFile(options.configPath);
  const lines = original === '' ? [] : original.split('\n');
  const block = buildAiderBlock({
    analyticsLogPath: options.analyticsLogPath,
    ...(options.llmHistoryPath !== undefined ? { llmHistoryPath: options.llmHistoryPath } : {}),
    marker,
  });

  const blocks = findManagedBlocks(lines, marker);
  const conflictingKeys = findConflictingKeys(lines, blocks, AIDER_MANAGED_KEYS);

  let newLines: string[];
  if (blocks.length > 0) {
    // Ersetze den ersten Block an seiner Position, entferne alle (stray) Blöcke.
    const firstStart = blocks[0]?.[0] ?? 0;
    const inBlock = (i: number): boolean => blocks.some(([s, e]) => i >= s && i <= e);
    newLines = [];
    for (let i = 0; i < lines.length; i += 1) {
      if (i === firstStart) {
        newLines.push(...block);
      }
      if (inBlock(i)) {
        continue;
      }
      newLines.push(lines[i] ?? '');
    }
  } else {
    // Kein Block: an das Ende anhängen, mit einer Leerzeile Abstand.
    const base = [...lines];
    while (base.length > 0 && (base[base.length - 1] ?? '').trim() === '') {
      base.pop();
    }
    newLines = base.length > 0 ? [...base, '', ...block] : [...block];
  }

  const newText = render(newLines);
  const changed = newText !== original;

  let backupPath: string | null = null;
  if (changed) {
    if (existed) {
      backupPath = backupSettingsFile(options.configPath, now);
    }
    writeConfigFile(options.configPath, newText);
  }

  return {
    configPath: options.configPath,
    created: changed && !existed,
    changed,
    backupPath,
    block,
    conflictingKeys,
  };
}

/**
 * Entfernt exakt den verwalteten Block (inkl. einer unmittelbar davor stehenden
 * Leerzeile) und lässt alles andere unangetastet. Fehlt die Datei oder gibt es
 * keinen Block, wird nichts geschrieben.
 */
export function uninstallAiderConfig(
  options: UninstallAiderConfigOptions,
): UninstallAiderConfigResult {
  const marker = options.marker ?? DEFAULT_AIDER_MARKER;
  const now = options.now ?? new Date();

  if (!existsSync(options.configPath)) {
    return { configPath: options.configPath, existed: false, changed: false, backupPath: null };
  }

  const { text: original } = readConfigFile(options.configPath);
  const lines = original === '' ? [] : original.split('\n');
  const blocks = findManagedBlocks(lines, marker);
  if (blocks.length === 0) {
    return { configPath: options.configPath, existed: true, changed: false, backupPath: null };
  }

  // Baue die zu entfernenden Zeilenindizes (Block + je eine Leerzeile davor).
  const remove = new Set<number>();
  for (const [s, e] of blocks) {
    for (let i = s; i <= e; i += 1) {
      remove.add(i);
    }
    if (s - 1 >= 0 && (lines[s - 1] ?? '').trim() === '') {
      remove.add(s - 1);
    }
  }
  const kept = lines.filter((_, i) => !remove.has(i));
  const newText = render(kept);
  const changed = newText !== original;

  let backupPath: string | null = null;
  if (changed) {
    backupPath = backupSettingsFile(options.configPath, now);
    writeConfigFile(options.configPath, newText);
  }

  return { configPath: options.configPath, existed: true, changed, backupPath };
}

/**
 * Prüft, ob in einem `.aider.conf.yml`-Text ein auditwall-verwalteter Block
 * installiert ist. Nützlich für `auditwall doctor` / Idempotenz-Checks von außen.
 */
export function isAuditWallAiderInstalled(
  text: unknown,
  marker: string = DEFAULT_AIDER_MARKER,
): boolean {
  if (typeof text !== 'string') {
    return false;
  }
  const lines = text.split('\n');
  return findManagedBlocks(lines, marker).length > 0;
}
