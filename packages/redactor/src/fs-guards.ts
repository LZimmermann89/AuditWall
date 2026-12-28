/**
 * Dateisystem-Schutz des Redactors (Pfad-Containment) —
 * eigenständig gehalten, damit `@auditwall/redactor` keine Abhängigkeit zu
 * anderen Paketen erhält.
 *
 * Bedrohung: Ein vor dem Schreiben im Session-Ordner platzierter Symlink
 * (z. B. `evidence/redaction-reports/…md` oder ein Vault-Blob → beliebiger
 * Pfad) würde ein normales `writeFileSync` so umlenken, dass der Redactor
 * eine angreiferkontrollierte Datei AUSSERHALB des Audit-Ordners
 * überschreibt.
 *
 * Gegenmaßnahmen (Gürtel + Hosenträger): `lstat`-Prüfung vor dem Öffnen
 * (Symlinks/Sonderdateien → Abbruch) und Öffnen mit `O_NOFOLLOW`, wo die
 * Plattform es anbietet.
 */

import { closeSync, constants as fsConstants, lstatSync, openSync, writeSync } from 'node:fs';

/** `O_NOFOLLOW`, falls die Plattform es anbietet (POSIX ja, Windows nein). */
const O_NOFOLLOW: number = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0;

function assertRegulaereDatei(pfad: string): void {
  let status;
  try {
    status = lstatSync(pfad);
  } catch (fehler) {
    if ((fehler as NodeJS.ErrnoException).code === 'ENOENT') {
      return;
    }
    throw fehler;
  }
  if (status.isSymbolicLink() || !status.isFile()) {
    throw new Error(
      `Sicherheitsabbruch: ${pfad} ist keine reguläre Datei (Symlink/Sonderdatei). ` +
        'Redaktions-/Vault-Dateien müssen reguläre Dateien im Session-Ordner sein: ' +
        'ein Symlink könnte Schreibzugriffe aus dem Audit-Verzeichnis herauslenken (Pfad-Containment).',
    );
  }
}

/**
 * Schreibt `daten` truncierend in eine REGULÄRE Datei (Symlink-Schutz per
 * `lstat` + `O_NOFOLLOW`). Neue Dateien sind nur für den Eigentümer lesbar.
 */
export function writeDateiSicher(pfad: string, daten: string): void {
  assertRegulaereDatei(pfad);
  let fd: number;
  try {
    fd = openSync(
      pfad,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | O_NOFOLLOW,
      0o600,
    );
  } catch (fehler) {
    if ((fehler as NodeJS.ErrnoException).code === 'ELOOP') {
      throw new Error(
        `Sicherheitsabbruch: ${pfad} ist ein symbolischer Link. Redaktions-/Vault-Dateien müssen ` +
          'reguläre Dateien im Session-Ordner sein (Pfad-Containment).',
      );
    }
    throw fehler;
  }
  try {
    if (daten.length > 0) {
      writeSync(fd, daten, null, 'utf8');
    }
  } finally {
    closeSync(fd);
  }
}
