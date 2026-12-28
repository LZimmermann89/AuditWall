/**
 * Entwicklerexport — die technische Beweis-Sammlung einer Session
 * für Entwickler:innen/Security: `events.jsonl` + `session.md` + Diffs +
 * Command-Outputs + Redaktionsbericht(e) + Manifest (+ Hash-Kette).
 *
 * {@link collectDeveloperExport} sammelt die Dateien aus einem Session-Ordner
 * als Liste `{ Archiv-Pfad, Bytes }` — nutzbar als eigenständiger ORDNER
 * (die CLI schreibt die Einträge in ein Verzeichnis) ODER als Teil des Packs.
 * Der verschlüsselte Rohdaten-Tresor `evidence/snapshots/raw-vault/` wird — wie
 * beim redigierten Standard-Export — HART AUSGESCHLOSSEN (Redaction by default).
 *
 * Rein lokal/offline, keine Runtime-Dependency. Der erzeugte `INDEX.md` ist
 * deterministisch (kein Date.now()). Linear in Datei-/Ordnergröße.
 */

import { existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

import { SESSION_FILES, loadSessionManifest, renderSessionMd } from '@auditwall/audit-store';
import { RAW_VAULT_SUBDIR } from '@auditwall/redactor';

import type { ZipEntryInput } from './zip-writer.js';

/** Dateiname des erzeugten Inhaltsverzeichnisses. */
export const DEV_EXPORT_INDEX_FILENAME = 'INDEX.md';

/** `raw-vault` als POSIX-Pfad (Archiv-Trenner ist immer '/'). */
const RAW_VAULT_POSIX = RAW_VAULT_SUBDIR.split(path.sep).join('/');

/** Dateien der ersten Ebene, die in den Entwicklerexport gehören. */
const TOP_LEVEL_FILES: readonly string[] = [
  SESSION_FILES.manifest,
  SESSION_FILES.sessionMd,
  SESSION_FILES.events,
  SESSION_FILES.hashChain,
  SESSION_FILES.redactions,
  SESSION_FILES.policyDecisions,
];

/** Evidenz-Unterordner, die mitgenommen werden (raw-vault bleibt außen vor). */
const EVIDENCE_DIRS: readonly string[] = [
  'evidence/diffs',
  'evidence/command-output',
  'evidence/redaction-reports',
];

/** Sammelt rekursiv reguläre Dateien unterhalb von `relPosix` (ohne raw-vault). */
function walk(baseDir: string, relPosix: string, out: ZipEntryInput[]): void {
  const absDir = path.join(baseDir, ...relPosix.split('/').filter((s) => s !== ''));
  if (!existsSync(absDir)) {
    return;
  }
  const eintraege = readdirSync(absDir, { withFileTypes: true }).sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );
  for (const eintrag of eintraege) {
    const kindPosix = relPosix === '' ? eintrag.name : `${relPosix}/${eintrag.name}`;
    if (kindPosix === RAW_VAULT_POSIX || kindPosix.startsWith(`${RAW_VAULT_POSIX}/`)) {
      continue; // Rohdaten-Tresor hart ausschließen.
    }
    if (eintrag.isDirectory()) {
      walk(baseDir, kindPosix, out);
    } else if (eintrag.isFile()) {
      out.push({
        path: kindPosix,
        bytes: readFileSync(path.join(baseDir, ...kindPosix.split('/'))),
      });
    }
    // Symlinks/Sonderdateien werden NICHT aufgenommen.
  }
}

/** Ergebnis von {@link collectDeveloperExport}. */
export interface DeveloperExport {
  /** Alle Dateien des Entwicklerexports (inkl. erzeugtem INDEX.md). */
  entries: ZipEntryInput[];
  /** Nur die Archiv-Pfade (sortiert), zur Anzeige. */
  paths: string[];
}

/** Erzeugt das deutsche Inhaltsverzeichnis (deterministisch). */
function buildIndex(paths: readonly string[]): string {
  const zeilen: string[] = [
    '# Entwicklerexport',
    '',
    'Technische Belege einer aufgezeichneten KI-Coding-Session.',
    'Lokal erzeugt, es wurden keine Daten übertragen.',
    '',
    'Der verschlüsselte Rohdaten-Tresor (`evidence/snapshots/raw-vault/`) ist',
    'in diesem Export NICHT enthalten.',
    '',
    '## Enthaltene Dateien',
    '',
  ];
  const beschreibung: Record<string, string> = {
    [SESSION_FILES.manifest]: 'Metadaten der Session (Agent, Zeit, Redaktionsmodus, Datei-Hashes).',
    [SESSION_FILES.sessionMd]: 'Menschenlesbare Zeitleiste (Derivat, nicht Teil der Kette).',
    [SESSION_FILES.events]: 'Append-only-Eventlog (eine Zeile = ein Ereignis).',
    [SESSION_FILES.hashChain]: 'Hash-Kette über die Events. Änderungen fallen bei der Prüfung auf.',
    [SESSION_FILES.redactions]: 'Protokoll der Redaktionen (Fundtyp/Stelle, nie das Geheimnis).',
    [SESSION_FILES.policyDecisions]: 'Protokoll der Policy-Entscheidungen (block/ask/flag).',
  };
  for (const p of paths) {
    if (p === DEV_EXPORT_INDEX_FILENAME) continue;
    const hinweis =
      beschreibung[p] ??
      (p.startsWith('evidence/diffs/')
        ? 'Diff-Beleg einer Datei-Änderung.'
        : p.startsWith('evidence/command-output/')
          ? 'Ausgabe eines ausgeführten Kommandos.'
          : p.startsWith('evidence/redaction-reports/')
            ? 'Redaktionsbericht (welche Muster wo redigiert wurden).'
            : 'Beleg.');
    zeilen.push(`- \`${p}\`: ${hinweis}`);
  }
  zeilen.push(
    '',
    '## Prüfen',
    '',
    'Die Integrität lässt sich mit `auditwall verify` bzw. `auditwall verify --pack`',
    'nachrechnen (Hash-Kette + Manifest-Datei-Hashes).',
    '',
    'Wichtig: Die Belege unter `evidence/` (Diffs, Command-Outputs,',
    'Redaktionsberichte) sind nur dann per Datei-Hash verankert, wenn die Session',
    '**finalisiert** (versiegelt) ist. Bei einer noch OFFENEN Session deckt sie kein',
    'Hash und keine Signatur, sie lassen sich dann unbemerkt verändern.',
    '',
    '---',
    '',
    '_Dieser Export wurde lokal erstellt. Es wurden keine Daten übertragen._',
    '',
  );
  return zeilen.join('\n');
}

/**
 * Sammelt den Entwicklerexport eines Session-Ordners. Außer dem Manifest darf jede
 * Datei fehlen, sie wird dann übersprungen. Der Rohdaten-Tresor bleibt ausgeschlossen.
 */
export function collectDeveloperExport(sessionDir: string): DeveloperExport {
  const entries: ZipEntryInput[] = [];
  const offen = loadSessionManifest(sessionDir).finalized_at === null;
  for (const datei of TOP_LEVEL_FILES) {
    if (datei === SESSION_FILES.sessionMd && offen) {
      entries.push({ path: datei, bytes: Buffer.from(renderSessionMd(sessionDir), 'utf8') });
      continue;
    }
    const pfad = path.join(sessionDir, datei);
    if (existsSync(pfad)) {
      entries.push({ path: datei, bytes: readFileSync(pfad) });
    }
  }
  for (const dir of EVIDENCE_DIRS) {
    walk(sessionDir, dir, entries);
  }

  const pfadeVorIndex = entries.map((e) => e.path).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const index = buildIndex(pfadeVorIndex);
  entries.push({ path: DEV_EXPORT_INDEX_FILENAME, bytes: Buffer.from(index, 'utf8') });

  const paths = entries.map((e) => e.path).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return { entries, paths };
}
