/**
 * tool-kinds.ts: Was tut ein Werkzeug, unabhängig davon, wie der Agent es nennt?
 *
 * Claude Code nennt die Shell `Bash`, Gemini CLI `run_shell_command`; Dateien ändern
 * `Edit`, `replace` oder `apply_patch`. Regeln, Berichte, Git-Belege und Erklärungen
 * fragen die Bedeutung hier ab. Ein neuer Werkzeugname gehört nur in diese Datei.
 *
 * Quellen der Namen: https://code.claude.com/docs/en/hooks,
 * https://developers.openai.com/codex/hooks und
 * https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/tools.md
 */

/** Bedeutung eines Werkzeugs; `other` heißt: unbekannt oder ohne eigene Auswertung. */
export type ToolKind =
  'shell' | 'write' | 'edit' | 'read' | 'list' | 'search' | 'network' | 'other';

/** Namen in Kleinbuchstaben; verglichen wird ohne Rücksicht auf die Schreibweise. */
const NAMEN: Readonly<Record<Exclude<ToolKind, 'other'>, readonly string[]>> = {
  shell: ['bash', 'shell', 'local_shell', 'terminal', 'exec_command', 'run_shell_command'],
  write: ['write', 'writefile', 'write_file', 'create', 'create_file'],
  edit: [
    'edit',
    'multiedit',
    'notebookedit',
    'edit_file',
    'apply_patch',
    'applypatch',
    'patch',
    'replace',
    'str_replace',
    'str_replace_editor',
    'str_replace_based_edit_tool',
  ],
  read: ['read', 'readfile', 'read_file', 'read_many_files', 'notebookread', 'open_file', 'view'],
  list: ['ls', 'glob', 'list_dir', 'list_files', 'list_directory', 'file_search'],
  search: ['grep', 'search', 'grep_search', 'search_file_content', 'ripgrep', 'code_search'],
  network: ['webfetch', 'websearch', 'web_fetch', 'web_search', 'google_web_search', 'fetch'],
};

const ART_JE_NAME: ReadonlyMap<string, ToolKind> = new Map(
  Object.entries(NAMEN).flatMap(([art, namen]) =>
    namen.map((name): [string, ToolKind] => [name, art as ToolKind]),
  ),
);

/** Bedeutung eines eingebauten Werkzeugs. MCP-Werkzeuge sind immer `other`. */
export function toolKind(name: string): ToolKind {
  return ART_JE_NAME.get(name.toLowerCase()) ?? 'other';
}

/** Führt das Werkzeug ein Kommando aus? */
export function runsCommands(name: string): boolean {
  return toolKind(name) === 'shell';
}

/** Verändert das Werkzeug Dateien? */
export function changesFiles(name: string): boolean {
  const art = toolKind(name);
  return art === 'write' || art === 'edit';
}

/** Werkzeug eines MCP-Servers, zerlegt in Server und Werkzeug. */
export interface McpToolName {
  server: string;
  tool: string;
}

/**
 * Zerlegt den Namen eines MCP-Werkzeugs. Claude Code und Codex schreiben
 * `mcp__server__werkzeug`. Gemini CLI schreibt `mcp_server_werkzeug`; enthält dort der
 * Servername selbst einen Unterstrich, ist die Grenze nicht erkennbar, und der Rest
 * zählt zum Werkzeug.
 */
export function parseMcpToolName(name: string): McpToolName | null {
  const doppelt = /^mcp__(.+?)__(.+)$/s.exec(name) ?? /^mcp_([^_]+)_(.+)$/s.exec(name);
  if (doppelt === null) return null;
  return { server: doppelt[1] as string, tool: doppelt[2] as string };
}

/** Kopfzeilen eines Patches im Format von `apply_patch`, die eine Datei nennen. */
const PATCH_DATEI = /^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$/gm;

/** Dateien, die ein Patch anlegt, ändert, löscht oder verschiebt. */
export function patchedFiles(patch: string): string[] {
  const dateien = [...patch.matchAll(PATCH_DATEI)].map((treffer) => (treffer[1] as string).trim());
  return [...new Set(dateien)].filter((datei) => datei !== '');
}

/** Felder, in denen Werkzeuge eine einzelne Datei oder einen Ordner nennen. */
const PFADFELDER = ['file_path', 'path', 'notebook_path', 'dir_path'] as const;

/**
 * Felder mit Suchmustern: `glob` (Claude Code), `include_pattern` und `include`
 * (Gemini CLI). Die Muster grenzen ein, welche Dateien das Werkzeug liest.
 */
const MUSTERFELDER = ['glob', 'include_pattern', 'include'] as const;

type Eingabe = Readonly<Record<string, unknown>>;

function alsObjekt(input: unknown): Eingabe | null {
  return typeof input === 'object' && input !== null && !Array.isArray(input)
    ? (input as Eingabe)
    : null;
}

function texte(wert: unknown): string[] {
  const liste = Array.isArray(wert) ? wert : [wert];
  return liste.filter((teil): teil is string => typeof teil === 'string' && teil.trim() !== '');
}

/**
 * Kommando, das der Aufruf ausführt. Werkzeuge, die Dateien ändern, führen im Feld
 * `command` etwas anderes: `apply_patch` den Patch, `str_replace_editor` die Teilfunktion.
 */
export function toolCommand(name: string, input: unknown): string | undefined {
  const command = alsObjekt(input)?.['command'];
  return typeof command === 'string' && !changesFiles(name) ? command : undefined;
}

/** Ordner, in dem ein Shell-Werkzeug sein Kommando ausführt (`dir_path` bei Gemini CLI). */
export function toolWorkingDir(name: string, input: unknown): string | undefined {
  return runsCommands(name) ? texte(alsObjekt(input)?.['dir_path'])[0] : undefined;
}

/** Dateien und Ordner, die der Aufruf ausdrücklich nennt, auch die eines Patches. */
export function toolFilePaths(name: string, input: unknown): string[] {
  const eingabe = alsObjekt(input);
  if (eingabe === null) return [];
  const pfade = PFADFELDER.filter((feld) => feld !== 'dir_path' || !runsCommands(name)).flatMap(
    (feld) => texte(eingabe[feld]),
  );
  pfade.push(...texte(eingabe['file_paths']));
  const command = eingabe['command'];
  if (typeof command === 'string' && changesFiles(name)) pfade.push(...patchedFiles(command));
  return [...new Set(pfade)];
}

/** Suchmuster des Aufrufs samt dem Ordner, für den sie gelten; Ausschlüsse fehlen. */
export function toolSearchPatterns(input: unknown): { ordner: string; muster: string[] } {
  const eingabe = alsObjekt(input);
  if (eingabe === null) return { ordner: '', muster: [] };
  const ordner = texte(eingabe['path'])[0] ?? texte(eingabe['dir_path'])[0] ?? '';
  const muster = MUSTERFELDER.flatMap((feld) => texte(eingabe[feld]))
    .flatMap((eintrag) => eintrag.split(/\s+/))
    .filter((teil) => teil !== '' && !teil.startsWith('!'));
  return { ordner, muster };
}
