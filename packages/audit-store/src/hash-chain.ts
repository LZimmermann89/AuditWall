/**
 * Hash-Kette des Audit Stores (tamper-evident, nicht tamper-proof).
 *
 * Konstruktion (siehe docs/HASH-KETTE.md):
 *   event_hash = "sha256:" + hex(sha256(prev_event_hash + "\n" + canonicalJson(eventOhneIntegrity)))
 *
 * Genesis-Regel für das erste Event einer Session:
 *   prev_event_hash = "sha256:" + hex(sha256("auditwall-genesis:" + session_id))
 *
 * `events.jsonl` enthält pro Zeile das volle Event inklusive `integrity`;
 * `hash-chain.jsonl` enthält pro Zeile nur {event_id, prev_event_hash, event_hash}.
 * `verifyChain` prüft beide Dateien gegeneinander UND rechnet jeden Hash neu.
 *
 * Schutz gegen Suffix-Truncation (Kürzen beider Dateien um die letzten Zeilen):
 * Bei FINALISIERTEN Sessions erzwingt `verifyChain` zusätzlich die im Manifest
 * verankerte Kettenlänge (`hash_chain.event_count`), die Datei-Hashes von
 * `events.jsonl`/`hash-chain.jsonl` und den Kettenabschluss (letztes Event ist
 * ein `session.end`-Event). Grenze (siehe docs/HASH-KETTE.md §4):
 * Für eine noch OFFENE Session ist eine Suffix-Kürzung mit der Kette allein
 * NICHT erkennbar — erst die signierte, finalisierte Länge (Ed25519-Signatur
 * über das Manifest im Audit-Pack) schließt diese Lücke vollständig.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { canonicalJson } from './canonical.js';
import { appendDateiSicher } from './fs-guards.js';

/** Dateiname des Eventlogs innerhalb eines Session-Ordners. */
export const EVENTS_FILE = 'events.jsonl';

/** Dateiname der Hash-Kette innerhalb eines Session-Ordners. */
export const HASH_CHAIN_FILE = 'hash-chain.jsonl';

/** Dateiname des Session-Manifests (hier lokal, um Import-Zyklen mit store.ts zu vermeiden). */
const MANIFEST_FILE = 'manifest.json';

/** Berechnet `sha256:<hex>` über einen UTF-8-String. */
export function sha256Prefixed(data: string | Buffer): string {
  return `sha256:${createHash('sha256').update(data).digest('hex')}`;
}

/** Genesis-Hash einer Session: `sha256(hex("auditwall-genesis:" + session_id))`. */
export function genesisHash(sessionId: string): string {
  return sha256Prefixed(`auditwall-genesis:${sessionId}`);
}

/**
 * Berechnet den Ketten-Hash eines Events.
 * `eventWithoutIntegrity` ist das Event OHNE `integrity`-Block; es wird vor dem
 * Hashen kanonisch serialisiert (siehe `canonical.ts`).
 */
export function computeEventHash(prevEventHash: string, eventWithoutIntegrity: unknown): string {
  return sha256Prefixed(`${prevEventHash}\n${canonicalJson(eventWithoutIntegrity)}`);
}

/** Eine Zeile in `hash-chain.jsonl`. */
export interface HashChainEntry {
  event_id: string;
  prev_event_hash: string;
  event_hash: string;
}

/**
 * Hängt einen Ketten-Eintrag append-only an `hash-chain.jsonl` an
 * (`O_WRONLY | O_APPEND | O_CREAT`, dazu Symlink-Schutz per lstat +
 * `O_NOFOLLOW`, siehe fs-guards.ts) — bestehende Zeilen können nicht
 * überschrieben und Events nicht per Symlink umgelenkt werden.
 */
export function appendToChain(sessionDir: string, entry: HashChainEntry): void {
  const zeile = `${JSON.stringify({
    event_id: entry.event_id,
    prev_event_hash: entry.prev_event_hash,
    event_hash: entry.event_hash,
  })}\n`;
  appendDateiSicher(path.join(sessionDir, HASH_CHAIN_FILE), zeile);
}

/** Ergebnis von `verifyChain`. */
export interface VerifyChainResult {
  /** true, wenn alle Hashes nachrechenbar sind und beide Dateien zusammenpassen. */
  valid: boolean;
  /** Anzahl der geprüften Events. */
  eventCount: number;
  /** 0-basierter Index des ersten Bruchs (nur bei `valid === false`). */
  brokenAtIndex?: number;
  /** Event-ID an der Bruchstelle, soweit ermittelbar. */
  brokenEventId?: string;
  /** Deutsche Begründung des Bruchs (nur bei `valid === false`). */
  reason?: string;
}

/**
 * Liest den Inhalt einer Session-Datei (z. B. `events.jsonl`) als Buffer oder
 * liefert `null`, wenn sie fehlt. Diese Abstraktion entkoppelt die Ketten-
 * Prüfung von der Herkunft der Bytes: `verifyChain(sessionDir)` liest von der
 * Platte, während `verifyChainFiles` mit einem beliebigen Leser (z. B. den in
 * den SPEICHER entpackten Einträgen eines Audit-Packs) autark auf einem fremden
 * Rechner prüfen kann — ohne die Kette auf die Platte zu schreiben.
 */
export type SessionFileReader = (name: string) => Buffer | null;

interface ParsedLine {
  value: unknown;
  raw: string;
}

function readJsonlLines(inhalt: string): ParsedLine[] | string {
  const zeilen = inhalt.split('\n').filter((zeile) => zeile.trim() !== '');
  const ergebnis: ParsedLine[] = [];
  for (let i = 0; i < zeilen.length; i += 1) {
    const raw = zeilen[i] as string;
    try {
      ergebnis.push({ value: JSON.parse(raw), raw });
    } catch {
      return `Zeile ${i + 1} ist kein gültiges JSON`;
    }
  }
  return ergebnis;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function readString(record: Record<string, unknown> | null, key: string): string | null {
  if (record === null) {
    return null;
  }
  const wert = record[key];
  return typeof wert === 'string' ? wert : null;
}

function broken(
  eventCount: number,
  index: number,
  reason: string,
  eventId?: string,
): VerifyChainResult {
  const ergebnis: VerifyChainResult = {
    valid: false,
    eventCount,
    brokenAtIndex: index,
    reason,
  };
  if (eventId !== undefined) {
    ergebnis.brokenEventId = eventId;
  }
  return ergebnis;
}

/**
 * Für die Kettenprüfung relevante Manifest-Angaben einer Session.
 * `null`, wenn kein (parsebares) Manifest vorliegt — dann gelten nur die
 * reinen Kettenprüfungen (siehe docs/HASH-KETTE.md §4).
 */
interface ManifestAnchor {
  /** `finalized_at` ist ein String → Session gilt als finalisiert. */
  finalized: boolean;
  /** Enthält `manifest.files` mindestens einen Datei-Hash? */
  hatDateiHashes: boolean;
  /** Wurde `hash_chain.valid` bereits gesetzt (nur bei Finalisierung)? */
  hatKettenpruefung: boolean;
  /**
   * `manifest.session.session_id` — wird gegen die session_id des ersten
   * Events (und damit gegen den Genesis-Hash der Kette) abgeglichen. Ohne
   * diesen Abgleich ließe sich die Session-ID im Manifest frei umschreiben,
   * während die Kette weiter als gültig gemeldet würde.
   */
  sessionId: string | null;
  eventCount: number | null;
  eventsFileHash: string | null;
  chainFileHash: string | null;
}

function readManifestAnchor(read: SessionFileReader): ManifestAnchor | null {
  const manifestBuf = read(MANIFEST_FILE);
  if (manifestBuf === null) {
    return null;
  }
  let roh: unknown;
  try {
    roh = JSON.parse(manifestBuf.toString('utf8'));
  } catch {
    // Kaputtes Manifest wird von der Manifest-Prüfung der CLI gemeldet;
    // die Kettenprüfung bleibt hier auf die Kette beschränkt.
    return null;
  }
  const manifest = asRecord(roh);
  if (manifest === null) {
    return null;
  }
  const hashChain = asRecord(manifest['hash_chain']);
  const eventCount = hashChain?.['event_count'];
  const files = asRecord(manifest['files']);
  return {
    finalized: typeof manifest['finalized_at'] === 'string',
    hatDateiHashes: files !== null && Object.keys(files).length > 0,
    hatKettenpruefung: typeof hashChain?.['valid'] === 'boolean',
    sessionId: readString(asRecord(manifest['session']), 'session_id'),
    eventCount: typeof eventCount === 'number' && Number.isInteger(eventCount) ? eventCount : null,
    eventsFileHash: readString(files, EVENTS_FILE),
    chainFileHash: readString(files, HASH_CHAIN_FILE),
  };
}

/**
 * Downgrade-Erkennung (Finalized → Open): Setzt ein Angreifer bei einer
 * finalisierten Session `finalized_at` auf `null` zurück, um die
 * Truncation-Prüfungen zu umgehen, verraten ihn die übrigen
 * Finalisierungs-Spuren im Manifest — eine legitim OFFENE Session hat
 * IMMER `files = {}`, `hash_chain.valid = null` und `event_count = 0`
 * (siehe store.ts, openSession/finalizeSession).
 *
 * Liefert die deutsche Begründung des Verdachts oder `null`.
 */
function downgradeVerdacht(anker: ManifestAnchor, tatsaechlicheLaenge: number): string | null {
  if (anker.finalized) {
    return null;
  }
  if (anker.hatDateiHashes) {
    return (
      'manifest.json: Session ist als offen markiert (finalized_at = null), enthält aber ' +
      'bereits Datei-Hashes der Finalisierung (files): möglicher Downgrade-Angriff ' +
      '(finalized_at wurde nachträglich entfernt, um Truncation-Prüfungen zu umgehen)'
    );
  }
  if (anker.hatKettenpruefung) {
    return (
      'manifest.json: Session ist als offen markiert (finalized_at = null), hash_chain.valid ' +
      'ist aber bereits gesetzt: möglicher Downgrade-Angriff (finalized_at wurde entfernt)'
    );
  }
  if (anker.eventCount !== null && anker.eventCount > tatsaechlicheLaenge) {
    return (
      `manifest.json: Session ist als offen markiert, hash_chain.event_count (${anker.eventCount}) ` +
      `übersteigt aber die tatsächliche Kettenlänge (${tatsaechlicheLaenge}): mögliche ` +
      'Suffix-Truncation mit Downgrade der Finalisierung'
    );
  }
  return null;
}

/**
 * Prüft die Hash-Kette eines Session-Ordners:
 *   1. `events.jsonl` und `hash-chain.jsonl` müssen zeilenweise zusammenpassen
 *      (gleiche Anzahl, gleiche Event-IDs, gleiche Hashes).
 *   2. Jeder `event_hash` wird aus dem erwarteten `prev_event_hash` und dem
 *      kanonisch serialisierten Event (ohne `integrity`) NEU berechnet.
 *   3. Das erste Event muss auf den Genesis-Hash der Session verweisen;
 *      `manifest.session.session_id` muss (falls vorhanden) zur session_id
 *      des ersten Events passen — das Manifest ist damit an die Kette
 *      gebunden und lässt sich nicht auf eine fremde Session umschreiben.
 *   4. Bei FINALISIERTEN Sessions (Manifest mit `finalized_at`): Die
 *      Kettenlänge muss `manifest.hash_chain.event_count` entsprechen, die
 *      Datei-Hashes von `events.jsonl`/`hash-chain.jsonl` müssen zum Manifest
 *      passen und das letzte Event muss ein `session.end`-Event sein
 *      (Kettenabschluss). Damit wird eine Suffix-Truncation — das gemeinsame
 *      Kürzen beider Dateien um die letzten Zeilen — erkennbar.
 *
 * Liefert bei einem Bruch den 0-basierten Index der ersten Abweichung.
 */
export function verifyChain(sessionDir: string): VerifyChainResult {
  return verifyChainFiles((name) => {
    const pfad = path.join(sessionDir, name);
    try {
      return readFileSync(pfad);
    } catch (fehler) {
      if ((fehler as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw fehler;
    }
  });
}

/**
 * Wie {@link verifyChain}, aber quellen-agnostisch: Die Bytes von
 * `events.jsonl`, `hash-chain.jsonl` und `manifest.json` werden über einen
 * {@link SessionFileReader} bezogen. So lässt sich ein Audit-Pack AUTARK auf
 * einem fremden Rechner prüfen — die Einträge werden in den SPEICHER entpackt
 * und hier direkt geprüft, ohne die Kette je auf die Platte zu schreiben.
 *
 * Die Prüfschritte sind identisch zu {@link verifyChain} (siehe dort).
 */
export function verifyChainFiles(read: SessionFileReader): VerifyChainResult {
  const eventsBuf = read(EVENTS_FILE);
  if (eventsBuf === null) {
    return { valid: false, eventCount: 0, reason: `${EVENTS_FILE} fehlt im Session-Ordner` };
  }
  const ketteBuf = read(HASH_CHAIN_FILE);
  if (ketteBuf === null) {
    return { valid: false, eventCount: 0, reason: `${HASH_CHAIN_FILE} fehlt im Session-Ordner` };
  }

  const events = readJsonlLines(eventsBuf.toString('utf8'));
  if (typeof events === 'string') {
    return { valid: false, eventCount: 0, brokenAtIndex: 0, reason: `${EVENTS_FILE}: ${events}` };
  }
  const kette = readJsonlLines(ketteBuf.toString('utf8'));
  if (typeof kette === 'string') {
    return {
      valid: false,
      eventCount: events.length,
      brokenAtIndex: 0,
      reason: `${HASH_CHAIN_FILE}: ${kette}`,
    };
  }

  if (events.length === 0 && kette.length === 0) {
    // Auch eine komplett geleerte Kette darf einer finalisierten Session
    // nicht als gültig durchgehen (vollständige Suffix-Truncation) — und
    // ebenso wenig einer per Downgrade „wieder geöffneten" Session.
    const ankerLeer = readManifestAnchor(read);
    if (ankerLeer !== null) {
      if (ankerLeer.finalized) {
        return broken(
          0,
          0,
          'finalisierte Session enthält keine Events mehr, die Kette wurde vollständig entfernt (Manifest erwartet ' +
            `${ankerLeer.eventCount ?? 'mindestens 1'} Event(s))`,
        );
      }
      const verdachtLeer = downgradeVerdacht(ankerLeer, 0);
      if (verdachtLeer !== null) {
        return broken(0, 0, verdachtLeer);
      }
    }
    return { valid: true, eventCount: 0 };
  }

  const gemeinsameLaenge = Math.min(events.length, kette.length);
  let erwarteterPrev: string | null = null;
  let ersteSessionId: string | null = null;

  for (let i = 0; i < gemeinsameLaenge; i += 1) {
    const event = asRecord(events[i]?.value);
    const ketteEintrag = asRecord(kette[i]?.value);
    if (event === null) {
      return broken(events.length, i, `${EVENTS_FILE}: Zeile ${i + 1} ist kein Event-Objekt`);
    }
    if (ketteEintrag === null) {
      return broken(events.length, i, `${HASH_CHAIN_FILE}: Zeile ${i + 1} ist kein Ketten-Objekt`);
    }

    const eventId = readString(event, 'event_id');
    const integrity = asRecord(event['integrity']);
    const prevImEvent = readString(integrity, 'prev_event_hash');
    const hashImEvent = readString(integrity, 'event_hash');
    if (eventId === null || integrity === null || prevImEvent === null || hashImEvent === null) {
      return broken(
        events.length,
        i,
        `${EVENTS_FILE}: Zeile ${i + 1} hat keinen vollständigen integrity-Block`,
        eventId ?? undefined,
      );
    }

    if (erwarteterPrev === null) {
      // Genesis-Regel: prev-Hash des ersten Events hängt von der Session-ID ab.
      const session = asRecord(event['session']);
      const sessionId = readString(session, 'session_id');
      if (sessionId === null) {
        return broken(
          events.length,
          i,
          `${EVENTS_FILE}: erstes Event enthält keine session.session_id`,
          eventId,
        );
      }
      erwarteterPrev = genesisHash(sessionId);
      ersteSessionId = sessionId;
    }

    if (prevImEvent !== erwarteterPrev) {
      return broken(
        events.length,
        i,
        'prev_event_hash des Events weicht vom erwarteten Kettenwert ab (Zeile geändert, gelöscht oder eingefügt)',
        eventId,
      );
    }

    const eventOhneIntegrity: Record<string, unknown> = { ...event };
    delete eventOhneIntegrity['integrity'];
    const neuBerechnet = computeEventHash(erwarteterPrev, eventOhneIntegrity);
    if (neuBerechnet !== hashImEvent) {
      return broken(
        events.length,
        i,
        'event_hash stimmt nicht mit dem neu berechneten Hash überein (Event-Inhalt wurde verändert)',
        eventId,
      );
    }

    const ketteEventId = readString(ketteEintrag, 'event_id');
    const kettePrev = readString(ketteEintrag, 'prev_event_hash');
    const ketteHash = readString(ketteEintrag, 'event_hash');
    if (ketteEventId !== eventId || kettePrev !== erwarteterPrev || ketteHash !== neuBerechnet) {
      return broken(
        events.length,
        i,
        `${HASH_CHAIN_FILE}: Eintrag ${i + 1} passt nicht zum Event (Kette wurde verändert)`,
        eventId,
      );
    }

    erwarteterPrev = neuBerechnet;
  }

  // Manifest-Anker EINMAL lesen — sowohl die Längen-Toleranz direkt darunter als
  // auch die Suffix-/Downgrade-Prüfungen brauchen den finalized-Status.
  const anker = readManifestAnchor(read);

  if (events.length !== kette.length) {
    // Gutartiges Schreibfenster einer NOCH OFFENEN Session: appendEvent (store.ts)
    // schreibt events.jsonl VOR hash-chain.jsonl. Ein Live-Leser (Snapshot ohne
    // Session-Sperre) kann die Session daher zwischen beiden Appends mit genau
    // EINER noch un-verketteten Event-Zeile erwischen (events = kette + 1) — das
    // ist Nebenläufigkeit, keine Manipulation. Der voll verkettete Präfix
    // (kette.length Events) ist oben bereits Zeile für Zeile geprüft; die
    // nachfolgenden Session-ID-/Downgrade-Prüfungen laufen unverändert weiter.
    // Für FINALISIERTE Sessions und JEDE andere Abweichung (insbesondere
    // kette > events, also eine gekürzte Event-Datei) bleibt es beim harten Bruch.
    const transienterOffenerAnhang =
      (anker === null || !anker.finalized) && events.length === kette.length + 1;
    if (!transienterOffenerAnhang) {
      return broken(
        events.length,
        gemeinsameLaenge,
        `Anzahl der Zeilen weicht ab: ${EVENTS_FILE} hat ${events.length}, ${HASH_CHAIN_FILE} hat ${kette.length}`,
      );
    }
  }

  // Prüfung 4: Manifest-Anker (gegen Suffix-Truncation und Downgrade).
  if (anker !== null) {
    // Session-ID-Bindung: manifest.session.session_id muss zur session_id
    // des ersten Events (= Genesis-Hash der Kette) passen. Sonst ließe sich
    // die Session-ID im Manifest frei umschreiben — und Events könnten
    // unbemerkt einer fremden Session zugeschrieben werden (§3 der
    // Genesis-Doku). Gilt für offene UND finalisierte Sessions.
    if (anker.sessionId !== null && ersteSessionId !== null && anker.sessionId !== ersteSessionId) {
      return broken(
        events.length,
        0,
        'manifest.json: session.session_id weicht von der session_id des ersten Events ab, ' +
          'das Manifest gehört nicht zu dieser Kette (Session-ID wurde nachträglich geändert ' +
          'oder das Manifest wurde ausgetauscht)',
        readString(asRecord(events[0]?.value), 'event_id') ?? undefined,
      );
    }
    // Downgrade-Erkennung: „offene" Session mit Finalisierungs-Spuren.
    const verdacht = downgradeVerdacht(anker, events.length);
    if (verdacht !== null) {
      return broken(events.length, Math.max(events.length - 1, 0), verdacht);
    }
    if (!anker.finalized) {
      // Legitim offene Session: Es gelten nur die reinen Kettenprüfungen
      // (siehe docs/HASH-KETTE.md §4).
      return { valid: true, eventCount: events.length };
    }
    if (anker.eventCount !== null && anker.eventCount !== events.length) {
      return broken(
        events.length,
        Math.min(anker.eventCount, events.length),
        `manifest.json: hash_chain.event_count (${anker.eventCount}) weicht von der tatsächlichen Kettenlänge (${events.length}) ab: mögliche nachträgliche Kürzung oder Erweiterung der Kette`,
      );
    }
    const letztesEvent = asRecord(events[events.length - 1]?.value);
    const letzterTyp = readString(letztesEvent, 'event_type');
    if (events.length === 0 || letzterTyp !== 'session.end') {
      return broken(
        events.length,
        Math.max(events.length - 1, 0),
        'finalisierte Session endet nicht mit einem session.end-Event (Kettenabschluss fehlt: mögliche Suffix-Truncation)',
        readString(letztesEvent, 'event_id') ?? undefined,
      );
    }
    if (anker.eventsFileHash !== null && sha256Prefixed(eventsBuf) !== anker.eventsFileHash) {
      return broken(
        events.length,
        Math.max(events.length - 1, 0),
        `manifest.json: Datei-Hash von ${EVENTS_FILE} weicht vom Manifest ab (Datei wurde nach der Finalisierung verändert)`,
      );
    }
    if (anker.chainFileHash !== null && sha256Prefixed(ketteBuf) !== anker.chainFileHash) {
      return broken(
        events.length,
        Math.max(events.length - 1, 0),
        `manifest.json: Datei-Hash von ${HASH_CHAIN_FILE} weicht vom Manifest ab (Datei wurde nach der Finalisierung verändert)`,
      );
    }
  }

  return { valid: true, eventCount: events.length };
}
