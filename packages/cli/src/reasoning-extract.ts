/**
 * reasoning-extract.ts — belegbare Extraktion des vom Agenten AUSGEGEBENEN
 * Reasonings aus einem Claude-Code-Transkript (`transcript_path`).
 *
 * EHRLICHKEIT: Was hier extrahiert wird, ist
 * AUSSCHLIESSLICH vom Modell ausgegebener Text — die `thinking`-Content-Blöcke
 * der Anthropic-Messages-Antwort im JSONL-Transkript. Das ist eine MODELL-
 * AUSGABE, KEIN interner Gedanke und kein Grundwahrheits-Denkprotokoll.
 *
 * BELEGTE STRUKTUR (Recherche, verbindlich): Claude Code legt `transcript_path`
 * als JSONL ab (eine JSON-Zeile pro Event). Assistant-Zeilen tragen
 * `type:"assistant"` und ein `message`-Objekt mit `content: []`. Ein
 * Reasoning-Block hat die Form `{ type:"thinking", thinking:<string>,
 * signature:<string> }`; die sichtbare Antwort steht in `{ type:"text", text }`.
 * Unterschieden wird ausschließlich über `block.type`.
 *
 * KEIN PHANTOM (entscheidend): Ob der Reasoning-TEXT tatsächlich vorhanden ist,
 * ist modell-/konfigabhängig. Aktuelle Standardmodelle (Opus 4.8/4.7, Sonnet 5,
 * Fable 5, Mythos 5) fahren `display:"omitted"` → `thinking` ist LEER (""), es
 * bleibt nur die verschlüsselte `signature`. In diesem Regelfall wird NICHTS
 * erfunden: Die Funktion liefert `undefined`. Die `signature` wird NIEMALS als
 * Reasoning ausgegeben (sie ist opak, dient nur der Verifikation und hat
 * Secret-Charakter).
 *
 * ROBUSTHEIT: Fehlt die Datei, ist sie unlesbar/kaputt oder enthält keinen
 * nicht-leeren Reasoning-Text, wird still `undefined` zurückgegeben — nie ein
 * Fehler geworfen (fail-open). Die Datei wird größen-gedeckelt vom Ende her
 * gelesen (Kosten-/Speicher-Schutz).
 *
 * WICHTIG: Der zurückgegebene Text ist noch ROH (unredigiert). Die Redaktion
 * (@auditwall/redactor) erfolgt in der Ingest-Pipeline, bevor gespeichert wird.
 */

import { closeSync, fstatSync, openSync, readSync } from 'node:fs';

/**
 * Obergrenze der vom Ende gelesenen Transkript-Bytes. Ein Transkript kann
 * viele MB groß sein; der jüngste Assistant-Eintrag (mit dem finalen Reasoning)
 * liegt am Ende. Wir lesen daher nur ein gedeckeltes Fenster vom Dateiende —
 * das begrenzt Zeit und Speicher.
 */
export const MAX_TRANSCRIPT_TAIL_BYTES = 4 * 1024 * 1024;

/**
 * Obergrenze der extrahierten Reasoning-Zeichen. Deckelt einen (theoretisch)
 * sehr großen `thinking`-Block, bevor er durch Redaktion und Hash-Kette läuft.
 */
export const MAX_REASONING_CHARS = 32_768;

/** Optionen für {@link extractLatestClaudeReasoning} (Test-Injektion). */
export interface ExtractReasoningOptions {
  /** Max. vom Dateiende gelesene Bytes (Default {@link MAX_TRANSCRIPT_TAIL_BYTES}). */
  maxTailBytes?: number;
  /** Max. Zeichen des gelieferten Reasoning-Texts (Default {@link MAX_REASONING_CHARS}). */
  maxChars?: number;
}

/** Liest bis zu `maxBytes` vom ENDE einer Datei. Fail-safe: liefert `undefined` bei Fehler. */
function readFileTail(pfad: string, maxBytes: number): string | undefined {
  let fd: number | undefined;
  try {
    fd = openSync(pfad, 'r');
    const size = fstatSync(fd).size;
    if (size <= 0) return '';
    const readBytes = Math.min(size, Math.max(0, maxBytes));
    if (readBytes === 0) return '';
    const start = size - readBytes;
    const buf = Buffer.allocUnsafe(readBytes);
    let offset = 0;
    while (offset < readBytes) {
      const n = readSync(fd, buf, offset, readBytes - offset, start + offset);
      if (n <= 0) break;
      offset += n;
    }
    return buf.subarray(0, offset).toString('utf8');
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        /* ignorieren */
      }
    }
  }
}

function istRecord(wert: unknown): wert is Record<string, unknown> {
  return typeof wert === 'object' && wert !== null && !Array.isArray(wert);
}

/**
 * Sammelt den nicht-leeren `thinking`-Text aller `type:"thinking"`-Blöcke eines
 * Assistant-`message.content`-Arrays. Die opake `signature` wird NICHT
 * berücksichtigt. Liefert `undefined`, wenn kein nicht-leerer Text vorhanden ist.
 */
function reasoningAusContent(content: unknown): string | undefined {
  if (!Array.isArray(content)) return undefined;
  const teile: string[] = [];
  for (const block of content) {
    if (!istRecord(block)) continue;
    if (block['type'] !== 'thinking') continue;
    const text = block['thinking'];
    // NUR nicht-leeren, echten Text übernehmen. Bei display:"omitted" ist
    // `thinking` "" — dann bleibt es beim Leerfall (KEIN PHANTOM). Die
    // `signature` wird NIE als Reasoning gelesen.
    if (typeof text === 'string' && text.trim() !== '') {
      teile.push(text);
    }
  }
  if (teile.length === 0) return undefined;
  return teile.join('\n\n');
}

/**
 * Extrahiert das Reasoning des JÜNGSTEN Assistant-Eintrags aus einem
 * Claude-Code-JSONL-Transkript.
 *
 * Vorgehen: Datei vom Ende her gedeckelt lesen, Zeilen von HINTEN nach VORN
 * durchgehen und den jüngsten `type:"assistant"`-Eintrag mit einem
 * `message.content`-Array suchen. Aus dessen `thinking`-Blöcken den
 * nicht-leeren Text zusammenfassen. Findet sich kein solcher Eintrag oder ist
 * der Text leer, wird `undefined` geliefert (KEIN PHANTOM).
 *
 * @returns roher (unredigierter) Reasoning-Text oder `undefined`.
 */
export function extractLatestClaudeReasoning(
  transcriptPath: string,
  options: ExtractReasoningOptions = {},
): string | undefined {
  if (typeof transcriptPath !== 'string' || transcriptPath.trim() === '') return undefined;
  const maxTail = options.maxTailBytes ?? MAX_TRANSCRIPT_TAIL_BYTES;
  const maxChars = options.maxChars ?? MAX_REASONING_CHARS;

  const inhalt = readFileTail(transcriptPath, maxTail);
  if (inhalt === undefined || inhalt === '') return undefined;

  const zeilen = inhalt.split('\n');
  // Von HINTEN nach VORN: der jüngste Assistant-Eintrag zählt. Trailing-Zeilen
  // (z. B. file-history-snapshot) werden übersprungen; die evtl. angeschnittene
  // erste Fenster-Zeile scheitert beim Parsen und wird ausgelassen.
  for (let i = zeilen.length - 1; i >= 0; i -= 1) {
    const zeile = zeilen[i];
    if (zeile === undefined || zeile.trim() === '') continue;
    let obj: unknown;
    try {
      obj = JSON.parse(zeile);
    } catch {
      continue;
    }
    if (!istRecord(obj) || obj['type'] !== 'assistant') continue;
    const message = obj['message'];
    if (!istRecord(message)) return undefined; // jüngster Assistant-Eintrag, aber ohne message → Leerfall
    const reasoning = reasoningAusContent(message['content']);
    // Der jüngste Assistant-Eintrag ist maßgeblich: kein (nicht-leerer)
    // thinking-Text → Leerfall, NICHT weiter in ältere Einträge absteigen.
    if (reasoning === undefined) return undefined;
    return reasoning.length > maxChars
      ? `${reasoning.slice(0, maxChars)}\n[gekürzt für Audit-Erfassung]`
      : reasoning;
  }
  return undefined;
}
