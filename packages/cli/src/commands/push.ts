/**
 * `auditwall push <ziel-ordner> [--session <ref> | --all]`
 *
 * Exportiert das signierte, REDIGIERTE Audit-Pack finalisierter Session(en) in
 * einen (geteilten) Ziel-Ordner — der ethos-erhaltende Team-Weg: reines
 * Datei-IO, KEIN Server, KEIN Netz, KEIN Account, kein offener Port. Die
 * Team-Aggregation liest später genau diesen Ordner (siehe `auditwall team`).
 *
 * Naming: `<workspace>__<machineHash8>__<sessionId>.zip`. Der Vorgang ist
 * IDEMPOTENT: ist am Ziel bereits ein byte-identisches Pack vorhanden, wird es
 * übersprungen. Ein am selben Namen liegendes, ABWEICHENDES Pack (z. B. von
 * einer anderen Person / einem anderen Rechner) wird NIE überschrieben — es wird
 * als Konflikt gemeldet und unangetastet gelassen (fremde Belege schützen).
 *
 * Nur FINALISIERTE (versiegelte) Sessions werden gepusht: nur sie tragen den
 * signierten Längenanker und die verankerten Datei-Hashes, die ein belastbares
 * Beweispaket ausmachen. Rohdaten-Tresor wird NIE mitgepusht (redigiert, kein
 * --raw).
 */

import { randomBytes } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  fsyncSync,
  linkSync,
  mkdirSync,
  openSync,
  readSync,
  statSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import path from 'node:path';

import {
  listSessions,
  loadSessionManifest,
  resolveAuditRoot,
  type SessionManifest,
} from '@auditwall/audit-store';
import { buildAuditPack } from '@auditwall/export-pack';

import type { ParsedArgs } from '../args.js';
import { CliError, type CliContext } from '../context.js';
import { resolveSessionRef } from '../session-lookup.js';

const O_NOFOLLOW: number = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0;

/** Nur Zeichen, die gefahrlos in einem Dateinamen vorkommen (kein Pfadtrenner). */
function sanitizeSegment(wert: string, fallback: string): string {
  const bereinigt = wert.replaceAll(/[^A-Za-z0-9._-]+/g, '-').replaceAll(/^[-.]+|[-.]+$/g, '');
  return bereinigt === '' ? fallback : bereinigt;
}

/** 8-stelliges Maschinen-Kürzel aus dem pseudonymisierten `machine_name`. */
function machineHash8(machineName: string): string {
  const hex = machineName.startsWith('sha256:') ? machineName.slice('sha256:'.length) : machineName;
  const kurz = sanitizeSegment(hex, 'maschine').slice(0, 8);
  return kurz === '' ? 'maschine' : kurz;
}

/** Dateiname eines gepushten Packs: `<workspace>__<machineHash8>__<sessionId>.zip`. */
export function packFileName(manifest: SessionManifest): string {
  const ws = sanitizeSegment(manifest.workspace, 'workspace');
  const mh = machineHash8(manifest.machine_name);
  const sid = sanitizeSegment(manifest.session.session_id, 'session');
  return `${ws}__${mh}__${sid}.zip`;
}

/** Liest eine reguläre Datei symlink-sicher (O_NOFOLLOW). Wirft bei Symlink. */
function readRegularFile(pfad: string): Buffer {
  const fd = openSync(pfad, fsConstants.O_RDONLY | O_NOFOLLOW);
  try {
    const groesse = statSync(pfad).size;
    const buf = Buffer.allocUnsafe(groesse);
    let gelesen = 0;
    while (gelesen < groesse) {
      const n = readSync(fd, buf, gelesen, groesse - gelesen, gelesen);
      if (n <= 0) break;
      gelesen += n;
    }
    return gelesen === groesse ? buf : buf.subarray(0, gelesen);
  } finally {
    closeSync(fd);
  }
}

/** Ergebnis eines einzelnen Push-Versuchs. */
type PushOutcome = 'geschrieben' | 'uebersprungen' | 'konflikt';

/** Eindeutiger Temp-Name im Zielordner (versteckt, nie auf `.zip` endend). */
function temporaerName(finalPfad: string): string {
  const dir = path.dirname(finalPfad);
  const base = path.basename(finalPfad);
  return path.join(dir, `.${base}.tmp-${process.pid}-${randomBytes(8).toString('hex')}`);
}

/**
 * Schreibt `bytes` ATOMAR und exklusiv nach `pfad`, ohne je ein fremdes Pack zu
 * überschreiben. Ablauf:
 *   1. VOLLSTÄNDIG in eine eindeutige Temp-Datei im selben Ordner schreiben
 *      (O_EXCL|O_NOFOLLOW) und via `fsync` auf die Platte zwingen,
 *   2. mit `link()` unter dem finalen Namen veröffentlichen.
 *
 * `link()` ist atomar UND schlägt mit `EEXIST` fehl, falls der Zielname bereits
 * existiert — anders als `rename()` überschreibt es also NIE ein fremdes Pack
 * (fremde Belege schützen). Ein Abbruch (Absturz/Ctrl-C/volle
 * Platte) zwischen Schreiben und Veröffentlichen hinterlässt höchstens die
 * (versteckte) Temp-Datei, aber NIE ein halbes Pack am finalen Namen — der
 * legitime Re-Push wird dadurch nie fälschlich als „Konflikt" blockiert.
 * Existiert der finale Name bereits, entscheidet ein Byte-Vergleich:
 * identisch → übersprungen, abweichend → Konflikt.
 */
function schreibeExklusiv(pfad: string, bytes: Buffer): PushOutcome {
  const tempPfad = temporaerName(pfad);
  const fd = openSync(
    tempPfad,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | O_NOFOLLOW,
    0o644,
  );
  try {
    writeSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    // Atomar veröffentlichen — schlägt bei existierendem Ziel mit EEXIST fehl.
    linkSync(tempPfad, pfad);
    return 'geschrieben';
  } catch (fehler) {
    if ((fehler as NodeJS.ErrnoException).code === 'EEXIST') {
      // Bereits vorhanden: vergleichen — niemals blind überschreiben.
      try {
        const vorhanden = readRegularFile(pfad);
        return Buffer.compare(vorhanden, bytes) === 0 ? 'uebersprungen' : 'konflikt';
      } catch {
        // Nicht lesbar (z. B. Symlink an der Stelle) → als Konflikt behandeln.
        return 'konflikt';
      }
    }
    throw fehler;
  } finally {
    // Temp-Datei immer entfernen: nach erfolgreichem link() ist sie nur ein
    // zweiter Name für dieselben Daten (der finale Name bleibt bestehen); in
    // jedem Fehlerfall wird sie aufgeräumt, sodass kein Müll zurückbleibt.
    try {
      unlinkSync(tempPfad);
    } catch {
      /* bereits weg — egal */
    }
  }
}

/** Sammelt die zu pushenden, finalisierten Session-Ordner gemäß den Flags/Optionen. */
function selektiereSessions(ctx: CliContext, args: ParsedArgs, root: string): string[] {
  const alle = args.flags.has('all');
  const sessionRef = args.options['session'];

  if (alle && sessionRef !== undefined) {
    throw new CliError('Bitte entweder --all ODER --session <ref> angeben, nicht beides.');
  }
  if (!alle && sessionRef === undefined) {
    throw new CliError(
      'Bitte angeben, WAS gepusht werden soll: --all (alle finalisierten Sessions) ' +
        'oder --session <sessionOrdnerOderId>.',
    );
  }

  if (sessionRef !== undefined) {
    const sessionDir = resolveSessionRef(sessionRef, root, ctx.cwd, ctx.err);
    const manifest = loadSessionManifest(sessionDir);
    if (manifest.finalized_at === null) {
      throw new CliError(
        `Die Session »${sessionRef}« ist NICHT finalisiert (versiegelt) und kann daher nicht ` +
          'gepusht werden. Nur eine finalisierte Session trägt den signierten Längenanker und die ' +
          'verankerten Datei-Hashes. Beende sie zuerst (session.end) und push sie dann.',
      );
    }
    return [sessionDir];
  }

  // --all: alle finalisierten Sessions über alle Workspaces.
  return listSessions(root)
    .filter((s) => s.manifest !== null && s.manifest.finalized_at !== null)
    .map((s) => s.sessionDir);
}

/** Führt `auditwall push` aus. Liefert den Exit-Code. */
export function runPush(ctx: CliContext, args: ParsedArgs): number {
  const zielRef = args.positionals[0];
  if (zielRef === undefined || zielRef.trim() === '') {
    throw new CliError(
      'Bitte einen Ziel-Ordner angeben: auditwall push <ziel-ordner> [--all | --session <ref>]. ' +
        'Der Ziel-Ordner ist der geteilte Ablageort (z. B. ein Netz-/Cloud-Sync-Ordner). ' +
        'AuditWall schreibt dort nur Dateien, kein Server, kein Netz.',
    );
  }
  const zielDir = path.isAbsolute(zielRef) ? zielRef : path.resolve(ctx.cwd, zielRef);

  // Ziel-Ordner sicherstellen (kein Überschreiben einer Datei gleichen Namens).
  const zielStat = statSync(zielDir, { throwIfNoEntry: false });
  if (zielStat === undefined) {
    mkdirSync(zielDir, { recursive: true });
  } else if (!zielStat.isDirectory()) {
    throw new CliError(`Ziel »${zielDir}« existiert, ist aber kein Ordner.`);
  }

  const root = resolveAuditRoot(ctx.env);
  const sessions = selektiereSessions(ctx, args, root);

  if (sessions.length === 0) {
    ctx.out(
      'Keine finalisierten (versiegelten) Sessions gefunden, nichts zu pushen. ' +
        'Eine Session wird bei session.end finalisiert.',
    );
    return 0;
  }

  let geschrieben = 0;
  let uebersprungen = 0;
  let konflikte = 0;
  let fingerprint: string | undefined;

  for (const sessionDir of sessions) {
    const pack = buildAuditPack(sessionDir, { root, includeRaw: false });
    fingerprint = pack.fingerprint;
    const dateiname = packFileName(pack.manifest);
    const zielPfad = path.join(zielDir, dateiname);
    const outcome = schreibeExklusiv(zielPfad, pack.zipBytes);
    switch (outcome) {
      case 'geschrieben':
        geschrieben += 1;
        ctx.out(`gepusht:       ${dateiname}`);
        break;
      case 'uebersprungen':
        uebersprungen += 1;
        ctx.out(`übersprungen:  ${dateiname} (identisch bereits vorhanden)`);
        break;
      case 'konflikt':
        konflikte += 1;
        ctx.out(
          `KONFLIKT:      ${dateiname}: am Ziel liegt bereits ein ABWEICHENDES Pack gleichen ` +
            'Namens. Es wurde NICHT überschrieben (fremde Belege werden geschützt).',
        );
        break;
    }
  }

  ctx.out('');
  ctx.out(
    `Fertig: ${geschrieben} gepusht, ${uebersprungen} übersprungen, ${konflikte} Konflikt(e). ` +
      `Ziel-Ordner: ${zielDir}`,
  );
  if (fingerprint !== undefined) {
    ctx.out('');
    ctx.out(`Schlüssel-Fingerprint dieses Rechners: ${fingerprint}`);
    ctx.out(
      'Teil diesen Fingerprint dem Team über einen ZWEITEN Kanal mit. Erst damit lässt sich ' +
        'die Signatur einem Rechner zuordnen. Auswertung im Team: auditwall team <ziel-ordner>.',
    );
  }
  ctx.out('AuditWall hat nur Dateien in den Ziel-Ordner geschrieben.');
  // Konflikte sind eine Warnung, aber kein Abbruch: Exit 0.
  return 0;
}
