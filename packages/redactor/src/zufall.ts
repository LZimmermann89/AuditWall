/**
 * Unterscheidet Zufallswerte (Schlüssel, Token) von zusammengesetzten Namen.
 *
 * Der Zufallsgehalt nach Shannon allein reicht dafür nicht: Lange Dateinamen,
 * Verzeichnisse oder Bezeichner wie `ADAPTER-ABDECKUNG-2026-12-26` erreichen
 * dieselben Werte wie ein kurzer Schlüssel. Zwei Merkmale trennen besser:
 *
 * - die Wechselrate: In Zufallswerten wechseln Groß-, Kleinbuchstaben und Ziffern
 *   etwa bei jedem zweiten Zeichen, in Namen alle fünf bis sieben Zeichen;
 * - die Buchstabenpaare: In deutschen und englischen Wörtern bestehen fast alle
 *   Nachbarn aus den 200 häufigsten Paaren, in Zufallswerten nur etwa 30 Prozent.
 */

/** Die 200 häufigsten Buchstabenpaare deutscher und englischer Wörter. */
const HAEUFIGE_PAARE: ReadonlySet<string> = new Set(
  (
    'ab ac ad ag ai ak al am an ap ar as at au ba be bi bl bo br bu ca ce ch ci ck co cr ct da de ' +
    'di do du ea eb ec ed ee ef eg eh ei el em en ep er es et eu ev ex fa fe ff fi fo fr ga ge gi ' +
    'gl gr gs ha he hi hl ho hr ht ia ic id ie if ig il im in io ip ir is it iv iz ka ke ko kt la ' +
    'ld le li ll lo lt lu ly ma me mi mm mo mp na nc nd ne nf ng ni nk nn no ns nt nu nz ob oc od ' +
    'og ok ol om on oo op or os ot ou pa pe ph pi pl po pr pt pu qu ra rb rd re rg ri rk rl rm rn ' +
    'ro rr rs rt ru ry sa sc se sh si so sp ss st su ta te th ti to tr ts tt tu tz ud ue uf ul um ' +
    'un ur us ut va ve vi wa we wi wo ze zi zu'
  ).split(' '),
);

/** Ab dieser Wechselrate gilt ein Wert als zufällig. */
const WECHSELRATE_GRENZE = 0.34;

/** Unter diesem Anteil häufiger Paare gilt ein Wert als zufällig. */
const PAARANTEIL_GRENZE = 0.55;

/** Mit weniger Buchstabenpaaren ist der Anteil nicht aussagekräftig. */
const MINDEST_PAARE = 5;

/** Kürzere Bestandteile werden nicht für sich allein bewertet. */
const MINDEST_TEIL = 16;

const UUID_IM_TEXT = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;

/** Datum mit Uhrzeit (`2026-12-26T10-00-00`) und Kennungen von Sicherheitsmeldungen. */
const KENNUNG_IM_TEXT = /\d{4}-\d{2}-\d{2}(?:[T_][\d:.-]+Z?)?|GHSA(?:-[0-9a-z]{4}){3}/g;

/** Prüfsumme oder Commit hinter `@`, `:` oder `/`, etwa `aktion@4f2c…`. */
const HASH_IM_TEXT = /(?<=[@:/])[0-9a-f]{32,}(?![0-9a-z])/gi;

type Zeichenart = 'trenner' | 'klein' | 'gross' | 'ziffer';

function artVon(code: number): Zeichenart {
  if (code >= 97 && code <= 122) return 'klein';
  if (code >= 65 && code <= 90) return 'gross';
  if (code >= 48 && code <= 57) return 'ziffer';
  return 'trenner';
}

/**
 * Sieht die Zeichenfolge zufällig aus? Läuft in einem Durchgang, damit auch sehr
 * lange Werte schnell bewertet sind. Ein Lauf sind Zeichen gleicher Art; ein
 * Großbuchstabe am Wortanfang gehört zum Wort (`HTMLParser` hat zwei Läufe).
 */
function folgeWirktZufaellig(folge: string): boolean {
  let zeichen = 0;
  let laeufe = 0;
  let laufLaenge = 0;
  let paare = 0;
  let haeufige = 0;
  let vorher: Zeichenart = 'trenner';
  for (let i = 0; i < folge.length; i += 1) {
    const art = artVon(folge.charCodeAt(i));
    if (art !== 'trenner') {
      zeichen += 1;
      if (art === vorher) {
        laufLaenge += 1;
      } else {
        const wortanfang = vorher === 'gross' && art === 'klein' && laufLaenge === 1;
        if (!wortanfang) laeufe += 1;
        laufLaenge = 1;
      }
      const buchstabenpaar = art !== 'ziffer' && vorher !== 'ziffer' && vorher !== 'trenner';
      if (buchstabenpaar) {
        paare += 1;
        if (HAEUFIGE_PAARE.has(folge.slice(i - 1, i + 1).toLowerCase())) haeufige += 1;
      }
    }
    vorher = art;
  }
  if (zeichen === 0) return false;
  return (
    laeufe / zeichen > WECHSELRATE_GRENZE ||
    (paare >= MINDEST_PAARE && haeufige / paare < PAARANTEIL_GRENZE)
  );
}

/**
 * Wirkt der Wert wie ein Schlüssel oder Token? UUIDs, Prüfsummen und Zeitstempel darin
 * zählen nicht mit. Geprüft wird der ganze Wert und jeder längere Bestandteil für sich,
 * damit ein Schlüssel am Ende eines langen Namens nicht untergeht.
 */
export function wirktZufaellig(wert: string): boolean {
  const rest = wert
    .replace(UUID_IM_TEXT, ' ')
    .replace(HASH_IM_TEXT, ' ')
    .replace(KENNUNG_IM_TEXT, ' ');
  if (rest.replace(/[^A-Za-z0-9]/g, '').length < MINDEST_TEIL) return false;
  return (
    folgeWirktZufaellig(rest) ||
    rest
      .split(/[^A-Za-z0-9]+/)
      .some((teil) => teil.length >= MINDEST_TEIL && folgeWirktZufaellig(teil))
  );
}
