/**
 * Reine Auswertung einer `lsof`-Ausgabe auf Netzwerk-Sockets — ohne
 * Electron-, `child_process`- oder Dateisystem-Import, damit die
 * Verstoß-Erkennung als pure Funktion unter vitest (headless, Teil von
 * `npm run verify`) prüfbar ist. Das eigentliche Starten der gebauten App und
 * der `lsof`-Aufruf über den echten Prozessbaum liegen im headless-UNsicheren
 * Laufzeit-Skript `scripts/app-runtime-noport.mjs` (npm-Skript
 * `app:test:runtime`, NICHT Teil von `verify`). Fehlt ein
 * Display, meldet dieses Skript den Lauf EXPLIZIT als „übersprungen (kein
 * Display)" — niemals still grün.
 *
 * Signatur-Claim des Produkts (kein Port, keine ausgehende
 * Verbindung): Der AuditWall-Prozess (samt Renderer-/GPU-Kindern) darf
 *   - KEINEN lauschenden Inet-Socket öffnen (jede `(LISTEN)`-Zeile ist ein
 *     Verstoß — auch auf Loopback, denn „kein Port offen" gilt absolut),
 *   - KEINEN Inet-Socket auf einen konkreten lokalen Port BINDEN, ohne dass
 *     eine Fremdverbindung besteht (auch ein UDP-Socket ohne LISTEN-Zustand,
 *     z. B. mDNS 5353 oder SSDP 1900, hält einen Port offen) und
 *   - KEINE ausgehende Verbindung zu einem Nicht-Loopback-Ziel aufbauen
 *     (jede Verbindung mit Fremdadresse zu einem Nicht-Loopback-Host ist ein
 *     Verstoß).
 *
 * Unix-Domain-Sockets, Pipes und reguläre Dateien sind KEIN „Port" — nur
 * `IPv4`/`IPv6`-Sockets werden betrachtet. (Chromiums interne Mojo-IPC läuft
 * über Unix-Sockets/Pipes und ist damit korrekt ausgenommen.)
 */

/** Ein einzelner, aus der lsof-Ausgabe geparster Inet-Socket. */
export interface Netzwerksocket {
  /** Kommandoname (Spalte COMMAND), z. B. „Electron". */
  command: string;
  /** Prozess-ID (Spalte PID). */
  pid: string;
  /** Adressfamilie: „IPv4" oder „IPv6". */
  typ: 'IPv4' | 'IPv6';
  /** Protokoll aus der NODE-Spalte, z. B. „TCP" oder „UDP" (oder null). */
  protokoll: string | null;
  /** Lokale Adresse „host:port" (linke Seite von „->"). */
  lokal: string;
  /** Fremdadresse „host:port" (rechte Seite von „->") oder null, wenn keine. */
  fremd: string | null;
  /** Verbindungszustand in Klammern, z. B. „LISTEN"/„ESTABLISHED" (oder null). */
  zustand: string | null;
  /** Die ungekürzte NAME-Spalte (für Diagnose/Protokoll). */
  rohName: string;
}

/** Auswertung: gefundene Verstöße gegen den Kein-Port-Claim. */
export interface Netzwerkbefund {
  /** Alle geparsten Inet-Sockets (auch unverdächtige) — für das Protokoll. */
  sockets: Netzwerksocket[];
  /** Lauschende Inet-Sockets (jeder ein Verstoß). */
  listen: Netzwerksocket[];
  /**
   * Inet-Sockets ohne Fremdverbindung, die auf einen konkreten lokalen Port
   * gebunden sind (z. B. UDP `*:5353`) — jeder ein Verstoß, denn ein gebundener
   * Port ist ein offener Port, auch ohne LISTEN-Zustand.
   */
  gebunden: Netzwerksocket[];
  /** Ausgehende Verbindungen zu Nicht-Loopback-Zielen (jede ein Verstoß). */
  ausgehend: Netzwerksocket[];
  /**
   * true, wenn WEDER lauschende noch gebundene Sockets NOCH ausgehende
   * Nicht-Loopback-Verbindungen gefunden wurden.
   */
  sauber: boolean;
}

/**
 * Extrahiert den reinen Host aus einer „host:port"-Adresse (IPv4, IPv6 mit oder
 * ohne eckige Klammern, sowie „*"). Der Port (letztes „:<zahl|*>") wird entfernt;
 * bei IPv6 in eckigen Klammern wird der Klammerinhalt zurückgegeben.
 */
export function extrahiereHost(adresse: string): string {
  const wert = adresse.trim();
  if (wert === '') {
    return '';
  }
  // IPv6 in eckigen Klammern: [::1]:443 → ::1
  const klammer = /^\[([^\]]*)\]/.exec(wert);
  if (klammer !== null) {
    return klammer[1] ?? '';
  }
  // IPv6 ohne Klammern (mehr als ein „:") — der Port hängt hinter dem letzten „:".
  // Wir behandeln „*:*" und „host:port" gleich: alles nach dem LETZTEN „:" ist Port.
  const idx = wert.lastIndexOf(':');
  if (idx < 0) {
    return wert;
  }
  return wert.slice(0, idx);
}

/**
 * Extrahiert den Port aus einer „host:port"-Adresse (IPv4, IPv6 mit eckigen
 * Klammern sowie „*:*"). Rückgabe ist der Teil hinter dem letzten „:" (bzw.
 * hinter „]:" bei geklammertem IPv6). Ohne Port (kein „:") wird '' geliefert;
 * bei „*:*" ist der Port '*' (kein konkret gebundener Port).
 */
export function extrahierePort(adresse: string): string {
  const wert = adresse.trim();
  if (wert === '') {
    return '';
  }
  // IPv6 in eckigen Klammern: [::1]:443 → 443
  const klammer = /^\[[^\]]*\]:(.*)$/.exec(wert);
  if (klammer !== null) {
    return (klammer[1] ?? '').trim();
  }
  const idx = wert.lastIndexOf(':');
  if (idx < 0) {
    return '';
  }
  return wert.slice(idx + 1).trim();
}

/**
 * Ist `host` eine Loopback-/lokale Adresse? Loopback umfasst 127.0.0.0/8, „::1",
 * das IPv4-gemappte „::ffff:127.x", „localhost" sowie das unspezifizierte
 * „0.0.0.0"/„::" (dort baut die App keine echte Fremdverbindung auf). „*" (jede
 * Adresse) gilt NICHT als Loopback — ein `*`-Bind ist ein offener Port.
 */
export function istLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  if (h === '') {
    return true; // keine Fremdadresse → nicht ausgehend
  }
  if (h === 'localhost' || h === '::1' || h === '0.0.0.0' || h === '::') {
    return true;
  }
  if (/^127\./.test(h)) {
    return true;
  }
  if (/^::ffff:127\./.test(h)) {
    return true;
  }
  return false;
}

/**
 * Parst eine vollständige `lsof`-Ausgabe (empfohlen mit `-nP`, d. h. numerisch,
 * ohne Namensauflösung) in die Liste der Inet-Sockets. Nicht-Inet-Zeilen
 * (Dateien, Unix-Sockets, Pipes, Kopf-/Leerzeilen) werden übersprungen.
 */
export function parseLsof(text: string): Netzwerksocket[] {
  const sockets: Netzwerksocket[] = [];
  for (const zeile of text.split('\n')) {
    const roh = zeile.trimEnd();
    if (roh === '' || roh.startsWith('COMMAND')) {
      continue;
    }
    const tokens = roh.trim().split(/\s+/);
    // Adressfamilie (TYPE-Spalte) muss IPv4 oder IPv6 sein.
    const typIdx = tokens.findIndex((t) => t === 'IPv4' || t === 'IPv6');
    if (typIdx < 1) {
      continue; // keine Inet-Zeile (oder COMMAND/PID fehlen)
    }
    const typ = tokens[typIdx] as 'IPv4' | 'IPv6';
    const command = tokens[0] ?? '';
    const pid = tokens[1] ?? '';
    // NODE-Spalte (Protokoll) und NAME: NAME ist alles nach der NODE-Spalte.
    // Nach TYPE folgen DEVICE, SIZE/OFF, NODE, NAME…; die NODE-Spalte ist das
    // erste „TCP"/„UDP"-Token nach TYPE (fällt sie aus, bleibt protokoll null).
    let protokoll: string | null = null;
    let nameStart = typIdx + 1;
    for (let i = typIdx + 1; i < tokens.length; i += 1) {
      if (tokens[i] === 'TCP' || tokens[i] === 'UDP') {
        protokoll = tokens[i] as string;
        nameStart = i + 1;
        break;
      }
    }
    // Ohne erkannte NODE-Spalte: konservativ die letzte(n) Token(s) als NAME
    // nehmen (Adresse steht am Zeilenende).
    if (protokoll === null) {
      nameStart = tokens.length - 1;
    }
    const rohName = tokens.slice(nameStart).join(' ').trim();
    if (rohName === '') {
      continue;
    }
    const zustandMatch = /\(([A-Z_]+)\)\s*$/.exec(rohName);
    const zustand = zustandMatch !== null ? (zustandMatch[1] ?? null) : null;
    const adresse = rohName.replace(/\s*\([A-Z_]+\)\s*$/, '').trim();
    const pfeil = adresse.indexOf('->');
    const lokal = pfeil >= 0 ? adresse.slice(0, pfeil) : adresse;
    const fremd = pfeil >= 0 ? adresse.slice(pfeil + 2) : null;
    sockets.push({ command, pid, typ, protokoll, lokal, fremd, zustand, rohName });
  }
  return sockets;
}

/**
 * Bewertet eine `lsof`-Ausgabe gegen den Kein-Port-Claim. Ergebnis `sauber`
 * genau dann, wenn KEIN lauschender Inet-Socket, KEIN auf einen konkreten
 * lokalen Port gebundener Inet-Socket (ohne Fremdverbindung) UND KEINE
 * ausgehende Nicht-Loopback-Verbindung gefunden wurde.
 */
export function findeNetzwerkverstoesse(text: string): Netzwerkbefund {
  const sockets = parseLsof(text);
  const listen: Netzwerksocket[] = [];
  const gebunden: Netzwerksocket[] = [];
  const ausgehend: Netzwerksocket[] = [];
  for (const s of sockets) {
    if (s.zustand === 'LISTEN') {
      listen.push(s);
      continue;
    }
    if (s.fremd !== null) {
      // Eine Fremdadresse zu einem Nicht-Loopback-Host ist eine (versuchte oder
      // stehende) ausgehende Verbindung — unabhängig vom exakten Zustand. Eine
      // Verbindung mit Loopback-Ziel bleibt sauber.
      if (!istLoopbackHost(extrahiereHost(s.fremd))) {
        ausgehend.push(s);
      }
      continue;
    }
    // Kein Peer: ein auf einen KONKRETEN lokalen Port gebundener Socket hält
    // einen Port offen — unabhängig vom Protokoll (TCP wie UDP) und ohne
    // LISTEN-Zustand (UDP kennt keinen LISTEN). Nur „*:*"/kein Port ist sauber.
    const port = extrahierePort(s.lokal);
    if (port !== '' && port !== '*') {
      gebunden.push(s);
    }
  }
  return {
    sockets,
    listen,
    gebunden,
    ausgehend,
    sauber: listen.length === 0 && gebunden.length === 0 && ausgehend.length === 0,
  };
}

/**
 * Kurzer, menschenlesbarer Bericht der Verstöße (für Protokoll/CI-Ausgabe).
 * Bei sauberem Befund eine positive Bestätigungszeile.
 */
export function befundBericht(befund: Netzwerkbefund): string {
  if (befund.sauber) {
    return `OK: kein lauschender Port, keine Nicht-Loopback-Verbindung (${befund.sockets.length} Inet-Socket(s) geprüft).`;
  }
  const zeilen: string[] = [];
  for (const s of befund.listen) {
    zeilen.push(`LISTEN-Verstoß: ${s.command} (PID ${s.pid}) ${s.protokoll ?? '?'} ${s.rohName}`);
  }
  for (const s of befund.gebunden) {
    zeilen.push(
      `Gebundener-Port-Verstoß: ${s.command} (PID ${s.pid}) ${s.protokoll ?? '?'} ${s.rohName}`,
    );
  }
  for (const s of befund.ausgehend) {
    zeilen.push(
      `Ausgehend-Verstoß: ${s.command} (PID ${s.pid}) ${s.protokoll ?? '?'} ${s.rohName}`,
    );
  }
  return zeilen.join('\n');
}
