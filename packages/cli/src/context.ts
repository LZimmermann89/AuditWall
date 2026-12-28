/**
 * Ausführungskontext der CLI.
 *
 * Alle Befehle arbeiten ausschließlich über diesen Kontext (Umgebung,
 * Arbeitsverzeichnis, Ein-/Ausgabe). Dadurch sind sie ohne Prozess-Tricks
 * testbar: Tests übergeben ein temporäres `AUDITWALL_HOME` und fangen die
 * Ausgabe ab. Es gibt keinerlei Netzwerk-Ein-/Ausgabe.
 */

/** Ausführungskontext eines CLI-Aufrufs. */
export interface CliContext {
  /** Umgebungsvariablen (u. a. `AUDITWALL_HOME`). */
  env: NodeJS.ProcessEnv;
  /** Arbeitsverzeichnis des Aufrufs. */
  cwd: string;
  /** Schreibt eine Zeile auf stdout. */
  out: (line: string) => void;
  /** Schreibt eine Zeile auf stderr. */
  err: (line: string) => void;
  /** Liest die komplette Standardeingabe (nur von `ingest` genutzt). */
  readStdin: () => Promise<string>;
}

/** Home-Verzeichnis aus der Umgebung, `undefined` ohne Angabe. */
export function homeFromEnv(env: NodeJS.ProcessEnv): string | undefined {
  const home = env['HOME'] ?? env['USERPROFILE'];
  return home !== undefined && home.trim() !== '' ? home : undefined;
}

/**
 * Fehler mit definiertem Exit-Code.
 *
 * Konvention der CLI:
 *   0 = Erfolg
 *   1 = Prüfung fehlgeschlagen (z. B. Hash-Kette ungültig, Selbsttest rot)
 *   2 = Bedienungs-/Eingabe-/Konfigurationsfehler
 */
export class CliError extends Error {
  readonly exitCode: 1 | 2;

  constructor(message: string, exitCode: 1 | 2 = 2) {
    super(message);
    this.name = 'CliError';
    this.exitCode = exitCode;
  }
}
