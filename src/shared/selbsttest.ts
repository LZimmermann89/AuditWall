/**
 * Ergebnis des Netzwerk-Selbsttests in Worten. Ohne Abhängigkeiten, damit Main-Prozess
 * und Oberfläche dieselben Begriffe zeigen.
 */

/** Deutsche Bezeichnung eines Prüf- oder Gesamtergebnisses. */
export function selbsttestLabel(status: string): string {
  switch (status) {
    case 'uebersprungen':
      return 'ohne Ergebnis';
    case 'unvollstaendig':
      return 'unvollständig';
    case 'hinweis':
      return 'Hinweis';
    default:
      return status;
  }
}

/** CSS-Klasse; nur ein bestandener Test erscheint grün. */
export function selbsttestKlasse(status: string): string {
  switch (status) {
    case 'bestanden':
      return 'status--ok';
    case 'fehlgeschlagen':
      return 'status--fehler';
    case 'uebersprungen':
    case 'unvollstaendig':
      return 'status--warnung';
    default:
      return 'dezent';
  }
}
