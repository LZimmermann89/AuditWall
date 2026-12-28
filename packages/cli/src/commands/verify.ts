/**
 * `auditwall verify <sessionDirOderId>`
 *
 * Vollständige Integritätsprüfung einer Session:
 *   1. Hash-Kette komplett nachrechnen (jedes Event, Genesis-Regel),
 *   2. Abgleich `events.jsonl` ↔ `hash-chain.jsonl`,
 *   3. Manifest-Datei-Hashes nachrechnen (falls die Session finalisiert ist).
 *
 * Ausgabe: gültig/ungültig MIT erster Bruchstelle (Index, Event-ID, Grund).
 * Exit-Codes: 0 = gültig, 1 = ungültig (manipuliert/beschädigt),
 * 2 = Bedienungsfehler, 3 = unvollständig (verworfene Ereignisse bekannt).
 *
 * Hinweis: Die Kette ist tamper-EVIDENT — eine
 * Manipulation wird erkennbar, aber nicht unmöglich gemacht.
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

import {
  listSessionsById,
  loadSession,
  loadSessionManifest,
  readLastEventHash,
  resolveAuditRoot,
  verifyChain,
  type SessionManifest,
} from '@auditwall/audit-store';
import { verifyManifestFileHashes, type ManifestHashCheck } from '@auditwall/export-pack';

import type { ParsedArgs } from '../args.js';
import { CliError, type CliContext } from '../context.js';
import { countDroppedEvents } from '../ingest-core.js';
import { resolveSessionRef } from '../session-lookup.js';
import { runVerifyPack } from './verify-pack.js';

/**
 * Rechnet die im Manifest hinterlegten Datei-Hashes gegen die Dateien im
 * Session-Ordner nach. Teilt sich die Logik mit `verify --pack` über
 * {@link verifyManifestFileHashes} (nur der Datei-Leser unterscheidet sich:
 * hier von der Platte, dort aus den in den Speicher entpackten Pack-Einträgen).
 */
export function checkManifestFileHashes(
  sessionDir: string,
  manifest: SessionManifest,
): ManifestHashCheck {
  return verifyManifestFileHashes(manifest, (name) => {
    const pfad = path.join(sessionDir, name);
    return existsSync(pfad) ? readFileSync(pfad) : null;
  });
}

/** Befund zu einer Akte, an die eine andere anschließt. */
interface VorgaengerBefund {
  folder: string;
  /** Ordner der Akte; `null`, wenn sie im Audit-Ordner nicht mehr liegt. */
  sessionDir: string | null;
  /** Ist sie in sich gültig und endet sie noch mit dem verankerten Ereignis? */
  unveraendert: boolean;
}

/**
 * Geht von einer Folgeakte zurück bis zur ersten Akte der Sitzung und prüft jede:
 * Der Hash ihres letzten Ereignisses steht in der Kette der jeweils nächsten Akte.
 */
export function pruefeVorgaenger(root: string, sessionDir: string): VorgaengerBefund[] {
  const befunde: VorgaengerBefund[] = [];
  const besucht = new Set([path.basename(sessionDir)]);
  let aktuell = sessionDir;
  for (;;) {
    const { events, manifest } = loadSession(aktuell);
    const verweis = events[0]?.start?.continues;
    if (verweis === undefined || besucht.has(verweis.folder)) return befunde;
    besucht.add(verweis.folder);
    const akte = listSessionsById(root, manifest.session.session_id).find(
      ({ folderName }) => folderName === verweis.folder,
    );
    const ordner = akte?.sessionDir ?? null;
    const unveraendert =
      ordner !== null &&
      verifyChain(ordner).valid &&
      readLastEventHash(ordner) === verweis.event_hash;
    befunde.push({ folder: verweis.folder, sessionDir: ordner, unveraendert });
    if (ordner === null || !unveraendert) return befunde;
    aktuell = ordner;
  }
}

/** Führt `auditwall verify` aus. Liefert den Exit-Code (1 bei ungültig). */
export function runVerify(ctx: CliContext, args: ParsedArgs): number {
  // `verify --pack <zip>` prüft ein exportiertes Audit-Pack (autark, im Speicher).
  if (args.options['pack'] !== undefined) {
    return runVerifyPack(ctx, args);
  }
  const ref = args.positionals[0];
  if (ref === undefined) {
    throw new CliError(
      'Bitte eine Session angeben: auditwall verify <sessionOrdnerOderId>. ' +
        'Vorhandene Sessions zeigt »auditwall sessions«.',
    );
  }
  const root = resolveAuditRoot(ctx.env);
  const sessionDir = resolveSessionRef(ref, root, ctx.cwd, ctx.err);

  ctx.out(`Prüfe Session: ${sessionDir}`);

  // 1 + 2: Hash-Kette nachrechnen und gegen hash-chain.jsonl abgleichen.
  const kette = verifyChain(sessionDir);
  if (kette.valid) {
    ctx.out(`Hash-Kette: gültig, ${kette.eventCount} Event(s) nachgerechnet.`);
  } else {
    ctx.out('Hash-Kette: UNGÜLTIG.');
    const index = kette.brokenAtIndex !== undefined ? String(kette.brokenAtIndex) : 'unbekannt';
    const eventId = kette.brokenEventId ?? 'unbekannt';
    ctx.out(`Erste Bruchstelle: Index ${index}, Event ${eventId}.`);
    ctx.out(`Grund: ${kette.reason ?? 'nicht ermittelbar'}.`);
  }

  // 3: Manifest-Datei-Hashes (nur bei finalisierten Sessions vorhanden).
  let manifestOk = true;
  try {
    const manifest = loadSessionManifest(sessionDir);
    const check = checkManifestFileHashes(sessionDir, manifest);
    if (check.mismatches.length > 0) {
      manifestOk = false;
      ctx.out('Manifest-Datei-Hashes: UNGÜLTIG.');
      for (const abweichung of check.mismatches) {
        ctx.out(`  - ${abweichung}`);
      }
    } else if (!check.finalized) {
      ctx.out(
        'Manifest-Datei-Hashes: noch nicht vorhanden, die Session ist nicht finalisiert ' +
          '(Hashes werden bei session.end geschrieben).',
      );
    } else {
      ctx.out(`Manifest-Datei-Hashes: gültig, ${check.checked} Datei(en) nachgerechnet.`);
    }
  } catch (fehler) {
    manifestOk = false;
    ctx.out(`Manifest: UNGÜLTIG. ${fehler instanceof Error ? fehler.message : String(fehler)}`);
  }

  // Fortgesetzte Sitzung: Die früheren Akten gehören zum selben Vorgang.
  let vorgaengerOk = true;
  if (kette.valid && manifestOk) {
    for (const { folder, sessionDir: ordner, unveraendert } of pruefeVorgaenger(root, sessionDir)) {
      if (ordner === null) {
        ctx.out(
          `Vorgängerakte ${folder}: nicht im Audit-Ordner gefunden. Diese Akte setzt sie fort, ` +
            'der frühere Teil der Sitzung lässt sich hier nicht prüfen.',
        );
      } else if (unveraendert) {
        ctx.out(`Vorgängerakte ${folder}: gültig, schließt lückenlos an.`);
      } else {
        vorgaengerOk = false;
        ctx.out(`Vorgängerakte ${folder}: UNGÜLTIG. Einzeln prüfen: auditwall verify "${ordner}"`);
      }
    }
  }

  // Durable Lücken-Marker (verworfene Ereignisse) ausweisen: Schlägt
  // die Protokollierung eines Hooks fehl (nicht beschreibbarer Ordner, volle
  // Platte), geht das Ereignis — auch eine Blockade — verloren. Der Marker
  // macht diese Unvollständigkeit sichtbar; ohne ihn wirkte die Akte „vollständig".
  const verworfen = countDroppedEvents(root);
  if (verworfen > 0) {
    ctx.out('');
    ctx.out(
      `ACHTUNG: ${verworfen} Ereignis(se) konnten nicht protokolliert werden (siehe ` +
        `.auditwall/dropped-events.jsonl). Die Aufzeichnung in diesem Audit-Ordner ist ` +
        'möglicherweise unvollständig. Die Hash-Kette der vorhandenen Events bleibt davon ' +
        'unberührt, aber es fehlen Einträge.',
    );
  }

  const unveraendert = kette.valid && manifestOk;
  ctx.out('');
  if (!unveraendert) {
    // Höchste Schwere: aktive Manipulation/Beschädigung.
    ctx.out('Ergebnis: UNGÜLTIG. Die Session wurde nachträglich verändert oder ist beschädigt.');
    return 1;
  }
  if (!vorgaengerOk) {
    ctx.out(
      'Ergebnis: UNGÜLTIG. Diese Akte ist unverändert, eine frühere Akte derselben Sitzung ' +
        'wurde aber nachträglich verändert oder ist beschädigt.',
    );
    return 1;
  }
  if (verworfen > 0) {
    // Kette unverändert, aber bekannt unvollständig: kein GÜLTIG, non-zero
    // Exit, damit CI/Skripte eine lückenhafte Akte nicht als voll gültig lesen.
    ctx.out(
      `Ergebnis: UNVOLLSTÄNDIG. Hash-Kette und verankerte Dateien sind zwar unverändert, ` +
        `aber ${verworfen} Ereignis(se) konnten nicht protokolliert werden (siehe oben). ` +
        'Die Akte ist nicht vollständig und daher nicht ohne Vorbehalt gültig.',
    );
    return 3;
  }
  ctx.out(
    'Ergebnis: GÜLTIG. Hash-Kette und verankerte Dateien sind unverändert. ' +
      'Hinweis: Signiert wird erst das Audit-Pack (auditwall export). Die übrigen Angaben ' +
      'im Manifest sind hier noch nicht durch eine Signatur gedeckt.',
  );
  return 0;
}
