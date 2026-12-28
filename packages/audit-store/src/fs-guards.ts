/**
 * Dateisystem-Schutzmaßnahmen des Audit Stores (Pfad-Containment).
 *
 * Bedrohung: Ein vor dem Schreiben im Session-Ordner platzierter Symlink
 * (`events.jsonl` → beliebiger Pfad) würde ein normales `appendFileSync`
 * (Flag `'a'`) so umlenken, dass Audit-Events AUSSERHALB des Audit-Ordners
 * in eine angreiferkontrollierte Datei geschrieben werden.
 *
 * Gegenmaßnahmen (Gürtel + Hosenträger):
 * 1. `lstat`-Prüfung VOR jedem Öffnen: Existiert der Pfad, muss er eine
 *    reguläre Datei sein — Symlinks (und Sonderdateien wie FIFOs) führen
 *    zum Abbruch mit deutscher Fehlermeldung.
 * 2. Öffnen mit `O_NOFOLLOW` (wo das Betriebssystem es anbietet): Selbst im
 *    Rennen zwischen lstat und open folgt der Kernel keinem Symlink.
 */

import {
  closeSync,
  constants as fsConstants,
  lstatSync,
  mkdirSync,
  openSync,
  writeSync,
} from 'node:fs';

/**
 * Akten enthalten Eingaben, Befehle und Dateiinhalte. Lesen darf sie nur, wer sie
 * angelegt hat, auch auf einem Rechner mit mehreren Benutzern. Windows kennt diese
 * Rechte nicht; dort gelten die Berechtigungen des Benutzerprofils.
 */
const NUR_EIGENTUEMER_ORDNER = 0o700;
const NUR_EIGENTUEMER_DATEI = 0o600;

/** Legt einen Ordner samt fehlenden Elternordnern an, lesbar nur für den Eigentümer. */
export function ordnerAnlegen(pfad: string): void {
  mkdirSync(pfad, { recursive: true, mode: NUR_EIGENTUEMER_ORDNER });
}

/**
 * Bricht mit deutscher Fehlermeldung ab, wenn `pfad` existiert und KEINE
 * reguläre Datei ist (Symlink, FIFO, Device, …). Ein noch nicht existierender
 * Pfad ist zulässig (die Datei wird beim Öffnen angelegt).
 */
export function assertRegulaereDatei(pfad: string): void {
  let status;
  try {
    status = lstatSync(pfad);
  } catch (fehler) {
    if ((fehler as NodeJS.ErrnoException).code === 'ENOENT') {
      return;
    }
    throw fehler;
  }
  if (status.isSymbolicLink()) {
    throw new Error(
      `Sicherheitsabbruch: ${pfad} ist ein symbolischer Link. Audit-Dateien müssen reguläre ` +
        'Dateien im Session-Ordner sein: ein Symlink könnte Audit-Events aus dem ' +
        'Audit-Verzeichnis heraus umlenken (Pfad-Containment).',
    );
  }
  if (!status.isFile()) {
    throw new Error(
      `Sicherheitsabbruch: ${pfad} ist keine reguläre Datei. Audit-Dateien müssen reguläre ` +
        'Dateien im Session-Ordner sein (Pfad-Containment).',
    );
  }
}

/** `O_NOFOLLOW`, falls die Plattform es anbietet (POSIX ja, Windows nein). */
const O_NOFOLLOW: number = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0;

/**
 * Hängt `daten` append-only an eine REGULÄRE Datei an (legt sie bei Bedarf
 * an). Symlinks werden abgewiesen: per `lstat`-Prüfung und — wo verfügbar —
 * zusätzlich per `O_NOFOLLOW` beim Öffnen. Flags entsprechen ansonsten dem
 * bisherigen Verhalten von `appendFileSync(…, { flag: 'a' })`
 * (`O_WRONLY | O_APPEND | O_CREAT`): bestehende Zeilen können nie
 * überschrieben werden.
 */
export function appendDateiSicher(pfad: string, daten: string): void {
  assertRegulaereDatei(pfad);
  let fd: number;
  try {
    fd = openSync(
      pfad,
      fsConstants.O_WRONLY | fsConstants.O_APPEND | fsConstants.O_CREAT | O_NOFOLLOW,
      NUR_EIGENTUEMER_DATEI,
    );
  } catch (fehler) {
    if ((fehler as NodeJS.ErrnoException).code === 'ELOOP') {
      // O_NOFOLLOW hat einen Symlink abgefangen (Rennen nach der lstat-Prüfung).
      throw new Error(
        `Sicherheitsabbruch: ${pfad} ist ein symbolischer Link. Audit-Dateien müssen reguläre ` +
          'Dateien im Session-Ordner sein: ein Symlink könnte Audit-Events aus dem ' +
          'Audit-Verzeichnis heraus umlenken (Pfad-Containment).',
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

/**
 * Schreibt `daten` truncierend in eine REGULÄRE Datei (legt sie bei Bedarf an,
 * überschreibt vorhandenen Inhalt) — das gehärtete Gegenstück zu
 * `writeFileSync`. Symlinks werden wie bei {@link appendDateiSicher} sowohl per
 * `lstat`-Prüfung als auch — wo verfügbar — per `O_NOFOLLOW` abgewiesen, damit
 * ein vorab platzierter Symlink keinen auditor-kontrollierten Schreibzugriff aus
 * dem Audit-Ordner herauslenken kann. Neue Dateien sind nur für den Eigentümer lesbar.
 */
export function writeDateiSicher(pfad: string, daten: string): void {
  assertRegulaereDatei(pfad);
  let fd: number;
  try {
    fd = openSync(
      pfad,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | O_NOFOLLOW,
      NUR_EIGENTUEMER_DATEI,
    );
  } catch (fehler) {
    if ((fehler as NodeJS.ErrnoException).code === 'ELOOP') {
      throw new Error(
        `Sicherheitsabbruch: ${pfad} ist ein symbolischer Link. Audit-Dateien müssen reguläre ` +
          'Dateien im Session-Ordner sein. Ein Symlink könnte Schreibzugriffe von AuditWall aus dem ' +
          'Audit-Verzeichnis heraus umlenken.',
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
