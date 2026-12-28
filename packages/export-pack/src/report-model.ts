/**
 * Geteilte, fail-safe Aggregations-Helfer für die Reports.
 *
 * Diese Funktionen lesen NUR bereits redigierte Audit-Daten (events.jsonl u. a.)
 * und leiten daraus Kennzahlen ab. Sie sind robust gegen leere oder
 * kaputte Eingaben (kein Absturz — kaputte Zeilen werden übersprungen) und
 * arbeiten rein lokal/offline. Alle Schleifen sind linear in der Eingabegröße
 * (kein ReDoS, kein O(n²)).
 */

import {
  auditEventSchema,
  changesFiles,
  ELEVATED_RISK_LEVELS,
  isUnenforcedBlock,
  parseMcpToolName,
  runsCommands,
  summarizeActions,
  toolCommand,
  toolFilePaths,
  wasPrevented,
  type ActionRecord,
  type AuditEvent,
  type RiskLevel,
} from '@auditwall/audit-store';

/** true, wenn die Stufe „mittel“ oder höher ist. */
export function istErhoehtesRisiko(level: RiskLevel): boolean {
  return ELEVATED_RISK_LEVELS.has(level);
}

/**
 * Zerlegt einen JSONL-Text robust in geparste Objekte. Leere und syntaktisch
 * kaputte Zeilen werden übersprungen (fail-safe). `null`/`undefined` → `[]`.
 */
export function parseJsonlSafe(text: string | null | undefined): unknown[] {
  if (text === null || text === undefined || text === '') {
    return [];
  }
  const out: unknown[] = [];
  for (const zeile of text.split('\n')) {
    const getrimmt = zeile.trim();
    if (getrimmt === '') {
      continue;
    }
    try {
      out.push(JSON.parse(getrimmt));
    } catch {
      // Kaputte Zeile überspringen — die Aggregation bleibt robust.
    }
  }
  return out;
}

/**
 * Parst `events.jsonl` robust zu validierten {@link AuditEvent}s. Zeilen, die
 * dem Schema nicht genügen, werden übersprungen (die Reports zeigen dann eben
 * weniger — sie stürzen NIE ab).
 */
export function parseEventsSafe(text: string | null | undefined): AuditEvent[] {
  const events: AuditEvent[] = [];
  for (const roh of parseJsonlSafe(text)) {
    const ergebnis = auditEventSchema.safeParse(roh);
    if (ergebnis.success) {
      events.push(ergebnis.data);
    }
  }
  return events;
}

/** Liefert das (redigierte) Shell-Kommando eines Events, falls vorhanden. */
export function extractKommando(event: AuditEvent): string | undefined {
  if (event.tool === undefined || !runsCommands(event.tool.name)) {
    return undefined;
  }
  return toolCommand(event.tool.name, event.tool.input_redacted);
}

/** Dateien, die ein Werkzeug ändert (redigiert); ein Patch kann mehrere nennen. */
export function extractDateipfade(event: AuditEvent): string[] {
  return event.tool !== undefined && changesFiles(event.tool.name)
    ? toolFilePaths(event.tool.name, event.tool.input_redacted)
    : [];
}

/** Liefert den (redigierten) Dateipfad eines Events, falls vorhanden. */
export function extractDateipfad(event: AuditEvent): string | undefined {
  return extractDateipfade(event)[0];
}

/** Liefert den (redigierten) Pfad, den ein beliebiges Werkzeug anspricht. */
export function extractZielpfad(event: AuditEvent): string | undefined {
  return event.tool === undefined
    ? undefined
    : toolFilePaths(event.tool.name, event.tool.input_redacted)[0];
}

/** Servername eines MCP-Werkzeugs oder `undefined`; nie der Rohinhalt. */
export function extractMcpServer(event: AuditEvent): string | undefined {
  return event.tool === undefined ? undefined : parseMcpToolName(event.tool.name)?.server;
}

/** Zusammenfassung der Aktivität einer Session (aus den Events). */
export interface ActivitySummary {
  /** Anzahl eingereichter User-Prompts. */
  prompts: number;
  /** Anzahl angezeigter Assistant-Antworten. */
  assistantMessages: number;
  /** Ausgeführte Tool-Aufrufe, auch solche mit Fehler am Ende. */
  toolCalls: number;
  /** Datei-Änderungen (Write/Edit/…). */
  filesChanged: number;
  /** Ausgeführte Shell-Kommandos (Bash), auch solche mit Fehler am Ende. */
  commandsRun: number;
  /** Davon mit Fehler beendete Tool-Aufrufe (tool.error). */
  toolErrors: number;
}

/** Aggregiert die Aktivitätskennzahlen einer Event-Liste (linear). */
export function summarizeActivity(events: readonly AuditEvent[]): ActivitySummary {
  const summary: ActivitySummary = {
    prompts: 0,
    assistantMessages: 0,
    toolCalls: 0,
    filesChanged: 0,
    commandsRun: 0,
    toolErrors: 0,
  };
  for (const event of events) {
    switch (event.event_type) {
      case 'prompt.user':
        summary.prompts += 1;
        break;
      case 'assistant.message':
        summary.assistantMessages += 1;
        break;
      case 'tool.post':
        summary.toolCalls += 1;
        summary.filesChanged += extractDateipfade(event).length;
        if (extractKommando(event) !== undefined) summary.commandsRun += 1;
        break;
      case 'tool.error':
        // Ein gescheiterter Aufruf lief trotzdem; nur eine Datei-Änderung ist damit nicht belegt.
        summary.toolCalls += 1;
        summary.toolErrors += 1;
        if (extractKommando(event) !== undefined) summary.commandsRun += 1;
        break;
      default:
        break;
    }
  }
  return summary;
}

// ---------------------------------------------------------------------------
// Signal → Klartext (einfache Sprache, Niveau B1)
//
// Die Policy Engine legt maschinenlesbare Risiko-Kürzel in `risk.signals` ab
// (z. B. `destructive-mass-delete`). Für Fachfremde sind diese Kürzel
// unverständlich. Die folgende Tabelle übersetzt jedes bekannte Signal in einen
// kurzen, aktiven Satz. UNBEKANNTE Signale erhalten einen neutralen Fallback —
// das rohe Kürzel steht NIE unübersetzt als einzige Information da.
//
// Es wird BEOBACHTEND formuliert („Es sollte …", „Es wurde …"), nie werden
// Absichten oder „Gedanken" der KI erfunden.
// ---------------------------------------------------------------------------

/**
 * Exakte Übersetzungen der tatsächlich in `packages/policy-engine` erzeugten
 * `risk_signal`-Werte (siehe rules.ts) sowie einiger sprechender Alias-Kürzel.
 */
const SIGNAL_KLARTEXT: Readonly<Record<string, string>> = {
  // Zerstörerische Kommandos (rules.ts: destructive-*)
  'destructive-rm-rf-root':
    'Es sollte ein ganzes System- oder Wurzelverzeichnis gelöscht werden. Das hätte sehr viele Daten unwiederbringlich zerstört.',
  'destructive-mkfs':
    'Ein Datenträger sollte neu formatiert werden. Dabei gehen alle Daten darauf verloren.',
  'destructive-dd-device':
    'Es sollte direkt auf einen Datenträger geschrieben werden. Das kann vorhandene Daten unwiederbringlich zerstören.',
  'destructive-device-redirect':
    'Eine Ausgabe sollte direkt auf ein Gerät umgeleitet werden. Das kann vorhandene Daten zerstören.',
  'destructive-forkbomb':
    'Ein Kommando hätte den Rechner durch endlos viele Prozesse lahmlegen können.',
  'destructive-chmod-777-root':
    'Wichtige System-Dateien sollten für alle frei zugänglich gemacht werden. Das ist ein Sicherheitsrisiko.',
  'destructive-mass-devnull':
    'Viele Dateien sollten auf einmal geleert oder ins Nichts umgeleitet werden. Ihr Inhalt wäre verloren gewesen.',
  'destructive-mass-delete': 'Es sollten viele Dateien auf einmal gelöscht werden.',
  // Geheimnisse / Ausgaben
  'secret-in-output':
    'In einer Ausgabe war ein Geheimnis (zum Beispiel ein Passwort oder ein Zugangsschlüssel) enthalten.',
  'long-output-secrets': 'Eine sehr lange Ausgabe enthielt möglicherweise vertrauliche Angaben.',
  // Workspace-Grenzen
  'write-outside-workspace':
    'Es sollte eine Datei außerhalb des Projektordners geschrieben werden.',
  'delete-outside-workspace': 'Es sollten Dateien außerhalb des Projektordners gelöscht werden.',
  // Git
  'git-push': 'Änderungen sollten in ein entferntes Code-Lager (Git) hochgeladen werden.',
  'git-force-push':
    'Änderungen sollten erzwungen in ein entferntes Code-Lager (Git) geladen werden. Das kann dort vorhandene Arbeit überschreiben.',
  'git-reset-hard':
    'Der Code sollte hart auf einen früheren Stand zurückgesetzt werden. Nicht gesicherte Änderungen gehen dabei verloren.',
  'git-clean': 'Dateien, die noch nicht gesichert wurden, sollten aus dem Projekt entfernt werden.',
  'git-checkout-discard': 'Lokale Änderungen an Dateien sollten verworfen werden.',
  'git-stash-clear': 'Zwischengespeicherte Code-Änderungen sollten endgültig gelöscht werden.',
  'git-delete-commits':
    'Zweige oder frühere Stände des Codes sollten gelöscht werden, obwohl sie vielleicht nirgends sonst gesichert waren.',
  // Wirkung nach außen, Container
  publish:
    'Es sollte etwas veröffentlicht werden (zum Beispiel ein Programmpaket oder eine Version). Das lässt sich nicht sicher zurückholen.',
  'cloud-change':
    'In einem Online-Dienst sollte etwas angelegt, geändert oder gelöscht werden (zum Beispiel eine Datenbank oder ein Zugangsschlüssel).',
  'container-data-delete':
    'Es sollten gespeicherte Daten von Containern gelöscht werden, zum Beispiel eine Testdatenbank.',
  'container-host-access':
    'Es sollte ein Container gestartet werden, der auf den Rechner außerhalb des Projekts zugreifen kann. Was darin geschieht, sieht die Aufzeichnung nicht.',
  // Netzwerk / Datenbank / sensible Bereiche
  'network-command': 'Es sollte eine Verbindung ins Internet aufgebaut werden.',
  'sensitive-file-write':
    'Es sollte in eine besonders schützenswerte Datei geschrieben werden (zum Beispiel eine Konfigurations- oder Zugangsdatei).',
  'db-migration': 'Es sollte die Struktur einer Datenbank verändert werden.',
  'production-path': 'Die Aktion betraf einen Bereich, der zum Live-Betrieb (Produktion) gehört.',
  'sensitive-code-area':
    'Es ging um besonders wichtigen Code (zum Beispiel für Bezahlung, Anmeldung oder Sicherheit).',
  // Schutz der Audit-Akten und der Aufzeichnung
  'audit-records-change':
    'Es sollten Dateien der Audit-Akte selbst verändert oder gelöscht werden. Danach wäre die Akte kein Beleg mehr.',
  'audit-key-read':
    'Es sollte der geheime Schlüssel gelesen werden, mit dem Audit-Pakete unterschrieben werden.',
  'audit-records-access':
    'Es wurde auf den Ordner mit den Audit-Akten zugegriffen, ohne dass der Zweck erkennbar war.',
  'recording-off':
    'Die Aufzeichnung durch AuditWall sollte abgeschaltet oder verändert werden, oder sie wurde es. Danach kann die Akte Lücken haben.',
  'sensitive-file-read':
    'Es sollte der Inhalt einer vertraulichen Datei gelesen werden (zum Beispiel Passwörter oder Zugangsschlüssel).',
  // Kommando-Auffälligkeiten
  'command-analysis-truncated':
    'Ein Kommando war zu lang, um vollständig auf Gefahren geprüft zu werden.',
  'command-input-truncated':
    'Die Eingabe eines Kommandos war zu lang, um vollständig aufgezeichnet zu werden.',
  'command-obfuscation':
    'Ein Kommando war so verschleiert, dass sein Zweck schwer zu erkennen war.',
  'interpreter-inline-code':
    'Es sollte direkt eingegebener Programmcode ausgeführt werden (zum Beispiel über Python oder Node).',
  'mcp-remote': 'Ein externes Werkzeug (MCP-Server) mit Internet-Verbindung war beteiligt.',
  // Sprechende Alias-Kürzel (falls sie in Regeln/Adaptern auftauchen)
  'ausserhalb-workspace': 'Die Aktion betraf Dateien außerhalb des Projektordners.',
  'code-aenderung': 'Es wurde Programmcode verändert.',
  netzwerk: 'Es sollte eine Verbindung ins Internet aufgebaut werden.',
  network: 'Es sollte eine Verbindung ins Internet aufgebaut werden.',
  mcp: 'Ein externes Werkzeug (MCP-Server) war beteiligt.',
  auth: 'Es ging um Code für Anmeldung oder Zugang.',
  payment: 'Es ging um Code, der mit Bezahlen oder Geld zu tun hat.',
};

/** Neutraler Fallback für unbekannte Signale (nie das rohe Kürzel allein). */
const SIGNAL_FALLBACK = 'Diese Aktion wurde als riskant eingestuft.';

/**
 * Übersetzt ein einzelnes Risikosignal in einen fachfremd verständlichen Satz.
 * Reihenfolge: exakte Tabelle → bekannte Präfix-Familien (Kürzel mit `:` bzw.
 * Namensbereich) → neutraler Fallback. Wirft nie.
 */
export function signalKlartext(signal: string): string {
  const exakt = SIGNAL_KLARTEXT[signal];
  if (exakt !== undefined) {
    return exakt;
  }
  const doppelpunkt = signal.indexOf(':');
  const praefix = doppelpunkt === -1 ? signal : signal.slice(0, doppelpunkt);
  const rest = doppelpunkt === -1 ? '' : signal.slice(doppelpunkt + 1);
  switch (praefix) {
    case 'secret-fund':
      return 'Es wurde eine vertrauliche Angabe gefunden (zum Beispiel ein Passwort oder ein Zugangsschlüssel) und automatisch unkenntlich gemacht.';
    case 'multiple-rules':
      return 'Es wurden mehrere Sicherheitsregeln gleichzeitig ausgelöst.';
    case 'bereich':
      if (rest === 'payment' || rest === 'pay') {
        return 'Es ging um Code, der mit Bezahlen oder Geld zu tun hat.';
      }
      if (rest === 'auth' || rest === 'authentication' || rest === 'authorization') {
        return 'Es ging um Code für Anmeldung oder Zugang.';
      }
      return 'Es ging um Code aus einem besonders wichtigen Bereich.';
    case 'destruktiv':
      if (rest === 'massenloeschung') {
        return 'Es sollten viele Dateien auf einmal gelöscht werden.';
      }
      return 'Es wurde eine Aktion versucht, die Daten hätte zerstören können.';
    default:
      break;
  }
  // Familien-Fallback für künftige, noch nicht einzeln erfasste Kürzel.
  if (signal.startsWith('destructive-')) {
    return 'Es wurde eine Aktion versucht, die Daten hätte zerstören können.';
  }
  if (signal.startsWith('git-')) {
    return 'Es ging um eine Aktion am Code-Verlauf (Git).';
  }
  if (signal.startsWith('command-')) {
    return 'Bei einem ausgeführten Kommando gab es eine Auffälligkeit.';
  }
  return SIGNAL_FALLBACK;
}

/**
 * Übersetzt die Signal-Liste eines Risikos in einen zusammenhängenden
 * Klartext-Absatz (doppelte Sätze werden zusammengefasst). Leere Liste →
 * neutraler Fallback.
 */
export function risikoKlartext(signale: readonly string[]): string {
  if (signale.length === 0) {
    return SIGNAL_FALLBACK;
  }
  const saetze: string[] = [];
  const gesehen = new Set<string>();
  for (const signal of signale) {
    const satz = signalKlartext(signal);
    if (!gesehen.has(satz)) {
      gesehen.add(satz);
      saetze.push(satz);
    }
  }
  return saetze.join(' ');
}

// ---------------------------------------------------------------------------
// „Leicht erklärt" — Schritt-für-Schritt-Erzählung in einfacher Sprache
//
// Aus den Ereignissen wird eine kurze, nummerierte Erzählung abgeleitet.
// Ähnliche Ereignisse werden zusammengefasst (nicht jedes tool.post als eigener
// Schritt). Bei sehr vielen Ereignissen bleibt die Erzählung kurz, weil sie nur
// Höhepunkte + Zusammenfassung enthält. Robust bei 0/wenigen Ereignissen.
//
// Es wird ausschließlich aus belegbaren Daten abgeleitet (event_type, Zähler,
// risk.signals, redactions-Zahl) — nie werden Absichten erfunden.
// ---------------------------------------------------------------------------

/** Test-Runner-Kürzel, an denen ein Test-Kommando (heuristisch) erkennbar ist. */
const TEST_KOMMANDO_TOKEN: readonly string[] = [
  'npm test',
  'npm run test',
  'yarn test',
  'pnpm test',
  'vitest',
  'jest',
  'pytest',
  'go test',
  'cargo test',
  'mvn test',
  'gradle test',
  'dotnet test',
  'rspec',
  'phpunit',
];

/**
 * Deutsche Zahl + Nomen mit echter Ein-/Mehrzahl (statt „Ereignis(se)"): z. B.
 * `plural(1, 'Ereignis', 'Ereignisse')` → „1 Ereignis", `plural(2, …)` → „2 Ereignisse".
 */
export function plural(n: number, einzahl: string, mehrzahl: string): string {
  return `${n} ${n === 1 ? einzahl : mehrzahl}`;
}

/** Rangfolge der Risikostufen (für die Auswahl der schwersten Aktion). */
const LEVEL_RANK: Readonly<Record<RiskLevel, number>> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/**
 * Wählt die schwerste Aktion (höchster risk.score, bei Gleichstand höhere Stufe).
 * Deterministisch: bei völligem Gleichstand gewinnt die zuerst aufgetretene.
 */
function schwersteAktion(aktionen: readonly ActionRecord[]): ActionRecord | undefined {
  let best = aktionen[0];
  for (const aktion of aktionen) {
    if (
      best === undefined ||
      aktion.risk.score > best.risk.score ||
      (aktion.risk.score === best.risk.score &&
        LEVEL_RANK[aktion.risk.level] > LEVEL_RANK[best.risk.level])
    ) {
      best = aktion;
    }
  }
  return best;
}

/** true, wenn (heuristisch) ein Test-Kommando gestartet wurde. */
function istTestKommando(kommando: string): boolean {
  const klein = kommando.toLowerCase();
  return TEST_KOMMANDO_TOKEN.some((token) => klein.includes(token));
}

/** true, wenn irgendein Event das angegebene Signal trägt. */
function hatSignal(events: readonly AuditEvent[], signal: string): boolean {
  return events.some((event) => event.risk.signals.includes(signal));
}

/** Fasst Datei-Änderungen und Kommandos zu einem Satz zusammen. */
function arbeitsSatz(filesChanged: number, commandsRun: number): string | undefined {
  if (filesChanged > 0 && commandsRun > 0) {
    return (
      `Die KI hat ${plural(filesChanged, 'Datei', 'Dateien')} geändert und ` +
      `${plural(commandsRun, 'Kommando', 'Kommandos')} ausgeführt.`
    );
  }
  if (filesChanged > 0) {
    return `Die KI hat ${plural(filesChanged, 'Datei', 'Dateien')} geändert.`;
  }
  if (commandsRun > 0) {
    return `Die KI hat ${plural(commandsRun, 'Kommando', 'Kommandos')} ausgeführt.`;
  }
  return undefined;
}

/**
 * Die Aktionen, über die Berichte reden: erhöhtes Risiko, gesperrt oder abgelehnt.
 *
 * Einzige Zählgrundlage für Zusammenfassung, Risiko-Liste, „Leicht erklärt“,
 * Team-Bericht und Auditreife, damit überall dieselbe Zahl steht. Eine gewöhnliche
 * Bitte um Freigabe ohne erhöhtes Risiko gehört nicht dazu.
 */
export function riskanteAktionen(aktionen: readonly ActionRecord[]): ActionRecord[] {
  return aktionen.filter(
    (a) => istErhoehtesRisiko(a.risk.level) || wasPrevented(a) || a.decision?.action === 'block',
  );
}

/** Bitten um Freigabe und was danach aufgezeichnet wurde. */
export interface FreigabeZahlen {
  /** Aktionen, vor denen um Freigabe gebeten wurde. */
  angefragt: number;
  /** Davon danach ausgeführt. Nur eine Freigabe lässt das zu. */
  ausgefuehrt: number;
  /** Davon ohne aufgezeichnetes Ergebnis. */
  ohneErgebnis: number;
  /** Aktionen, die AuditWall gesperrt hat. */
  gesperrt: number;
  /** Aktionen, für die der Agent eine Ablehnung gemeldet hat. */
  abgelehnt: number;
}

/** Zählt Freigaben, Sperren und Ablehnungen je Aktion. */
export function zaehleFreigaben(aktionen: readonly ActionRecord[]): FreigabeZahlen {
  const angefragt = aktionen.filter((a) => a.approval !== 'none');
  return {
    angefragt: angefragt.length,
    ausgefuehrt: angefragt.filter((a) => a.outcome === 'executed' || a.outcome === 'failed').length,
    ohneErgebnis: angefragt.filter((a) => a.outcome === 'unknown').length,
    gesperrt: aktionen.filter((a) => a.outcome === 'blocked').length,
    abgelehnt: aktionen.filter((a) => a.outcome === 'denied').length,
  };
}

/** „einer Aktion“ oder „3 Aktionen“ nach „bei“, mit optionalem Beiwort. */
function beiAktionen(n: number, beiwort = ''): string {
  const wort = beiwort === '' ? '' : `${beiwort}n `;
  return n === 1 ? `einer ${wort}Aktion` : `${n} ${wort}Aktionen`;
}

/**
 * Sätze zu den auffälligen Aktionen. Jede Aktion kommt in genau einem Satz vor, die
 * Zahlen ergeben zusammen die Länge der Risiko-Liste.
 */
function saetzeZuRisiken(riskante: readonly ActionRecord[]): string[] {
  const gruppen = { gesperrt: 0, abgelehnt: 0, ohneWirkung: 0, erlaubt: 0, offen: 0, uebrig: 0 };
  for (const a of riskante) {
    if (a.outcome === 'blocked') gruppen.gesperrt += 1;
    else if (a.outcome === 'denied') gruppen.abgelehnt += 1;
    else if (isUnenforcedBlock(a)) gruppen.ohneWirkung += 1;
    else if (a.approval === 'none') gruppen.uebrig += 1;
    else if (a.outcome === 'unknown') gruppen.offen += 1;
    else gruppen.erlaubt += 1;
  }
  const saetze: string[] = [];
  const { gesperrt, abgelehnt, ohneWirkung, erlaubt, offen, uebrig } = gruppen;
  if (gesperrt > 0) {
    saetze.push(
      gesperrt === 1
        ? 'AuditWall hat eine Aktion gesperrt, bevor sie ausgeführt wurde.'
        : `AuditWall hat ${gesperrt} Aktionen gesperrt, bevor sie ausgeführt wurden.`,
    );
  }
  if (abgelehnt > 0) {
    saetze.push(
      abgelehnt === 1
        ? 'Eine Aktion wurde abgelehnt und nicht ausgeführt.'
        : `${abgelehnt} Aktionen wurden abgelehnt und nicht ausgeführt.`,
    );
  }
  if (ohneWirkung > 0) {
    saetze.push(
      `Bei ${beiAktionen(ohneWirkung)} verlangte eine Regel die Sperre, sie blieb aber ohne ` +
        'Wirkung auf den Agenten. Das sollte eine Person prüfen.',
    );
  }
  if (erlaubt > 0) {
    saetze.push(
      `Bei ${beiAktionen(erlaubt, 'riskante')} wurde vorher um Freigabe gebeten, danach ` +
        `${erlaubt === 1 ? 'wurde sie' : 'wurden sie'} ausgeführt.`,
    );
  }
  if (offen > 0) {
    saetze.push(
      `Bei ${beiAktionen(offen, 'riskante')} wurde um Freigabe gebeten, danach ist kein Ergebnis ` +
        'aufgezeichnet. Ob sie abgelehnt oder abgebrochen ' +
        `${offen === 1 ? 'wurde' : 'wurden'}, geht aus der Aufzeichnung nicht hervor.`,
    );
  }
  if (uebrig > 0) {
    // „weitere“ nur, wenn zuvor schon Aktionen genannt wurden.
    const beiwort = saetze.length > 0 ? 'weitere' : '';
    saetze.push(
      `Bei ${beiAktionen(uebrig, beiwort)} wurde ein erhöhtes Risiko festgestellt ` +
        '(Einzelheiten in der Risiko-Liste).',
    );
  }
  const schwerste = schwersteAktion(riskante);
  if (schwerste !== undefined && schwerste.risk.signals.length > 0) {
    const einleitung = riskante.length === 1 ? 'Erkannt wurde' : 'Am schwersten wiegt';
    saetze.push(`${einleitung}: ${risikoKlartext(schwerste.risk.signals)}`);
  }
  return saetze;
}

/**
 * Baut die „Leicht erklärt"-Erzählung (Liste kurzer Sätze) aus den Ereignissen.
 * Robust: leere Liste → genau ein erklärender Satz. Deterministisch.
 */
export function buildPlainLanguageSteps(
  events: readonly AuditEvent[],
  activity: ActivitySummary,
  redactionCount: number,
  riskante: readonly ActionRecord[] = riskanteAktionen(summarizeActions(events)),
): string[] {
  if (events.length === 0) {
    return [
      'Für diese Sitzung liegen keine Ereignisse vor. Daher lässt sich kein Ablauf beschreiben.',
    ];
  }

  const steps: string[] = [];

  // 1) Anweisungen der Person.
  if (activity.prompts === 1) {
    steps.push('Eine Person hat der KI eine Aufgabe gestellt.');
  } else if (activity.prompts > 1) {
    steps.push(`Eine Person hat der KI ${activity.prompts} Aufgaben nacheinander gestellt.`);
  }

  // 2) Arbeit (Dateien + Kommandos zusammengefasst).
  const arbeit = arbeitsSatz(activity.filesChanged, activity.commandsRun);
  if (arbeit !== undefined) {
    steps.push(arbeit);
  }

  // 3) Besonders wichtiger Code (belegt durch das Signal 'sensitive-code-area').
  if (hatSignal(events, 'sensitive-code-area')) {
    steps.push(
      'Darunter war Code, der besonders wichtig ist (zum Beispiel für Bezahlung, Anmeldung oder Sicherheit). Solche Änderungen sollten besonders sorgfältig geprüft werden.',
    );
  }

  // 4) Tests (heuristisch aus den Kommandos, für die ein Ergebnis vorliegt).
  const hatTests = events.some((event) => {
    if (event.event_type !== 'tool.post' && event.event_type !== 'tool.error') return false;
    const kommando = extractKommando(event);
    return kommando !== undefined && istTestKommando(kommando);
  });
  if (hatTests) {
    steps.push('Die KI hat Tests laufen lassen, um die Änderungen zu überprüfen.');
  }

  // 5) Auffällige Aktionen und ihr belegter Ausgang (das Wichtigste).
  steps.push(...saetzeZuRisiken(riskante));

  // 6) Redaktionen.
  if (redactionCount === 1) {
    steps.push(
      'Dabei wurde eine vertrauliche Angabe (zum Beispiel ein Passwort) automatisch unkenntlich gemacht, bevor sie gespeichert wurde.',
    );
  } else if (redactionCount > 1) {
    steps.push(
      `Dabei wurden ${redactionCount} vertrauliche Angaben (zum Beispiel Passwörter) automatisch unkenntlich gemacht, bevor sie gespeichert wurden.`,
    );
  }

  // 6b) Vom Agenten AUSGEGEBENES Reasoning (Modell-Ausgabe). EHRLICH: Das ist
  // KEIN interner Gedanke, sondern vom Modell ausgegebener Text — er wurde
  // redigiert mitprotokolliert, sofern der Agent ihn belegbar geliefert hat.
  const reasoningCount = events.filter(
    (event) => event.event_type === 'assistant.reasoning',
  ).length;
  if (reasoningCount > 0) {
    steps.push(
      reasoningCount === 1
        ? 'Der Assistent hat zu einem Schritt ein Reasoning ausgegeben (Modell-Ausgabe, keine internen Gedanken); es wurde redigiert mitprotokolliert.'
        : `Der Assistent hat zu ${reasoningCount} Schritten ein Reasoning ausgegeben (Modell-Ausgabe, keine internen Gedanken); es wurde redigiert mitprotokolliert.`,
    );
  }

  // 7) Abschluss.
  if (events.some((event) => event.event_type === 'assistant.message')) {
    steps.push('Am Ende hat die KI zusammengefasst, was sie getan hat.');
  } else if (events.some((event) => event.event_type === 'session.end')) {
    steps.push('Am Ende wurde die Sitzung ordnungsgemäß beendet.');
  }

  // Auffangnetz: sehr karge Sitzung ohne nennenswerte Ereignisse.
  if (steps.length === 0) {
    steps.push(
      'In dieser Sitzung wurden nur wenige Ereignisse aufgezeichnet. Es gab keine nennenswerten Änderungen oder riskanten Aktionen.',
    );
  }

  return steps;
}
