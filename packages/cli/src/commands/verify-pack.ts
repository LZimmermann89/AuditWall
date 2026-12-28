/**
 * `auditwall verify --pack <zip> [--key <public-key.pem>]`
 *
 * Prüft ein exportiertes Audit-Pack AUTARK — es genügen das Pack und der
 * öffentliche Schlüssel (aus dem Pack oder via `--key`). Das Pack wird IN DEN
 * SPEICHER entpackt (kein Entpacken auf die Platte) und geprüft:
 *   1. Hash-Kette über events.jsonl/hash-chain.jsonl,
 *   2. Manifest-Datei-Hashes gegen die Pack-Inhalte,
 *   3. Ed25519-Signatur manifest.sig gegen public-key.pem.
 *
 * Der Schlüssel-Fingerprint wird PROMINENT ausgegeben — er ist der
 * Vertrauensanker und MUSS out-of-band abgeglichen werden. Exit-Codes:
 * 0 = gültig, 1 = ungültig (erste Bruchstelle wird benannt), 2 = Bedienungsfehler.
 */

import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

import { verifyAuditPack, type VerifyPackOptions } from '@auditwall/export-pack';

import type { ParsedArgs } from '../args.js';
import { CliError, type CliContext } from '../context.js';

function leseDatei(ctx: CliContext, ref: string, was: string): Buffer {
  const pfad = path.isAbsolute(ref) ? ref : path.resolve(ctx.cwd, ref);
  if (!existsSync(pfad) || !statSync(pfad).isFile()) {
    throw new CliError(`${was} nicht gefunden: ${pfad}`);
  }
  return readFileSync(pfad);
}

/** Führt `auditwall verify --pack` aus. Liefert den Exit-Code (1 bei ungültig). */
export function runVerifyPack(ctx: CliContext, args: ParsedArgs): number {
  const packRef = args.options['pack'];
  if (packRef === undefined || packRef.trim() === '') {
    throw new CliError('Bitte den Pfad zum Audit-Pack angeben: auditwall verify --pack <zip>.');
  }
  const zipBytes = leseDatei(ctx, packRef, 'Audit-Pack');

  const optionen: VerifyPackOptions = {};
  const keyRef = args.options['key'];
  if (keyRef !== undefined) {
    optionen.publicKeyPem = leseDatei(ctx, keyRef, 'Public-Key (--key)').toString('utf8');
  }

  let ergebnis;
  try {
    ergebnis = verifyAuditPack(zipBytes, optionen);
  } catch (fehler) {
    // Kaputtes/gefährliches Archiv (Zip-Slip/Zip-Bomb/kaputte Offsets).
    ctx.out(`Audit-Pack: ${path.resolve(ctx.cwd, packRef)}`);
    ctx.out(
      `Ergebnis: UNGÜLTIG. Das Archiv konnte nicht sicher gelesen werden: ` +
        `${fehler instanceof Error ? fehler.message : String(fehler)}`,
    );
    return 1;
  }

  ctx.out(`Prüfe Audit-Pack: ${path.resolve(ctx.cwd, packRef)}`);

  // 1. Hash-Kette.
  if (ergebnis.chain.valid) {
    ctx.out(`Hash-Kette: gültig, ${ergebnis.chain.eventCount} Event(s) nachgerechnet.`);
  } else {
    ctx.out('Hash-Kette: UNGÜLTIG.');
    const index =
      ergebnis.chain.brokenAtIndex !== undefined
        ? String(ergebnis.chain.brokenAtIndex)
        : 'unbekannt';
    ctx.out(
      `  Erste Bruchstelle: Index ${index}, Event ${ergebnis.chain.brokenEventId ?? 'unbekannt'}.`,
    );
    ctx.out(`  Grund: ${ergebnis.chain.reason ?? 'nicht ermittelbar'}.`);
  }

  // 2. Manifest-Datei-Hashes.
  if ('error' in ergebnis.manifestHashes) {
    ctx.out(`Manifest-Datei-Hashes: UNGÜLTIG. ${ergebnis.manifestHashes.error}.`);
  } else if (ergebnis.manifestHashes.mismatches.length > 0) {
    ctx.out('Manifest-Datei-Hashes: UNGÜLTIG.');
    for (const abweichung of ergebnis.manifestHashes.mismatches) {
      ctx.out(`  - ${abweichung}`);
    }
  } else if (!ergebnis.manifestHashes.finalized) {
    ctx.out(
      'Manifest-Datei-Hashes: keine verankert, die Session ist nicht finalisiert ' +
        '(offene Session; nur die Kette wird geprüft).',
    );
  } else {
    ctx.out(
      `Manifest-Datei-Hashes: gültig, ${ergebnis.manifestHashes.checked} Datei(en) nachgerechnet.`,
    );
  }

  // 2b. Nicht verankerte (nicht durch das signierte Manifest gedeckte) Einträge.
  if (ergebnis.unanchored.length > 0) {
    ctx.out('Pack-Inhalt: UNGÜLTIG. Nicht durch das signierte Manifest gedeckte Einträge:');
    for (const eintrag of ergebnis.unanchored) {
      ctx.out(`  - ${eintrag}`);
    }
  }

  // 3. Signatur.
  const quelle =
    ergebnis.signature.keySource === 'extern'
      ? 'übergebener Schlüssel (--key)'
      : ergebnis.signature.keySource === 'pack'
        ? 'public-key.pem aus dem Pack'
        : 'kein Schlüssel verfügbar';
  if (ergebnis.signature.checked && ergebnis.signature.valid) {
    ctx.out(`Ed25519-Signatur: gültig, geprüft mit ${quelle}.`);
  } else {
    ctx.out(
      `Ed25519-Signatur: UNGÜLTIG. ${ergebnis.signature.reason ?? 'Prüfung fehlgeschlagen'}.`,
    );
  }

  // Wichtige, nicht-fatale Hinweise (z. B. offene, nicht versiegelte Session).
  if (ergebnis.warnings.length > 0) {
    ctx.out('');
    for (const hinweis of ergebnis.warnings) {
      ctx.out(`ACHTUNG: ${hinweis}`);
    }
  }

  // Fingerprint PROMINENT + out-of-band-Hinweis.
  ctx.out('');
  if (ergebnis.fingerprint !== undefined) {
    ctx.out('===========================================================================');
    ctx.out(`  Schlüssel-Fingerprint: ${ergebnis.fingerprint}`);
    ctx.out('  WICHTIG: Gleich diesen Fingerprint über einen ZWEITEN Kanal (Telefon,');
    ctx.out('  persönlich) mit dem Aussteller ab. Die Signatur zeigt nur, dass jemand');
    ctx.out('  den Schlüssel hatte. Ein verändertes Pack ließe sich mit einem anderen');
    ctx.out('  Schlüssel neu signieren.');
    ctx.out('===========================================================================');
    ctx.out('');
  }

  if (ergebnis.valid) {
    ctx.out(
      'Ergebnis: GÜLTIG. Hash-Kette, verankerte Datei-Hashes und Signatur stimmen. ' +
        'Gleich noch den Fingerprint ab.',
    );
    return 0;
  }
  ctx.out(`Ergebnis: UNGÜLTIG. ${ergebnis.reason ?? 'Die Prüfung ist fehlgeschlagen.'}`);
  return 1;
}
