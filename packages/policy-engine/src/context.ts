/**
 * Auswertungskontext der Policy Engine: die einmal vorberechnete Sicht auf
 * eine {@link PolicyInput}, die jeder Regel-Matcher erhält.
 *
 * Der Kontext bündelt die Bash-Zerlegung und die Helfer (Secret-Detektor,
 * Pfad-Auflösung), damit die Matcher schlank und rein bleiben. Welche Dateien
 * ein Kommando schreibt oder liest, ermittelt `analyzeFileAccess`. Er wird von {@link buildContext} erzeugt.
 */

import { classifyCommand, stripLineContinuations, type CommandSegment } from './classifier.js';
import { resolveInsideWorkspace, type PathResolution } from './paths.js';
import { fallbackSecretDetector } from './secret-detector.js';
import type { McpServerInfo, PolicyInput, SecretDetector } from './types.js';

/** Vorberechneter Auswertungskontext (Eingabe für jeden Regel-Matcher). */
export interface PolicyContext {
  /** Ursprüngliche Eingabe. */
  readonly input: PolicyInput;
  /** Tool-Name. */
  readonly toolName: string;
  /** Bash-Kommando (`''`, wenn keines). */
  readonly command: string;
  /** Zerlegte, normalisierte Kommando-Segmente. */
  readonly segments: readonly CommandSegment[];
  /** Vom Tool berührte Dateipfade. */
  readonly filePaths: readonly string[];
  /** Tool-Ausgabe (`''`, wenn keine). */
  readonly toolOutput: string;
  /** MCP-Server-Beschreibung (falls vorhanden). */
  readonly mcpServer: McpServerInfo | undefined;
  /** Workspace-Wurzel. */
  readonly workspaceRoot: string;
  /** Aktuelles Arbeitsverzeichnis. */
  readonly cwd: string;
  /** Ablageordner der Audit-Akten (`[]`, wenn unbekannt). */
  readonly auditRoots: readonly string[];
  /** Injizierter oder eingebauter Secret-Detektor. */
  readonly secretDetector: SecretDetector;
  /** Löst einen Pfad gegen Workspace/cwd auf. */
  resolvePath(pfad: string): PathResolution;
}

/** Baut den Auswertungskontext aus einer Eingabe (+ optionalem Detektor-Override). */
export function buildContext(input: PolicyInput, secretDetector?: SecretDetector): PolicyContext {
  const roh = input.command ?? '';
  // Für Regeln, die den ganzen Text durchsuchen (Datenbankbefehle, Forkbombe).
  const command = stripLineContinuations(roh);
  // Die Zerlegung liest den Originaltext: In Kommentaren und Here-Dokumenten
  // gilt ein Backslash am Zeilenende nicht als Fortsetzung.
  const segments = classifyCommand(roh);
  const filePaths = input.file_paths ?? [];
  const detector = secretDetector ?? input.secret_detector ?? fallbackSecretDetector;

  return {
    input,
    toolName: input.tool_name,
    command,
    segments,
    filePaths,
    toolOutput: input.tool_output ?? '',
    mcpServer: input.mcp_server,
    workspaceRoot: input.workspace_root,
    cwd: input.cwd,
    auditRoots: input.audit_roots ?? [],
    secretDetector: detector,
    resolvePath: (pfad: string): PathResolution =>
      resolveInsideWorkspace(pfad, input.workspace_root, input.cwd),
  };
}
