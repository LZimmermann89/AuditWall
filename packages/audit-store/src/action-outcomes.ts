/**
 * Fasst die Ereignisse einer Session zu Aktionen mit belegtem Ausgang zusammen.
 *
 * Ein Werkzeugaufruf hinterlässt bis zu fünf Ereignisse: geplant (`tool.pre`),
 * Regelprüfung (`policy.decision`), Rückfrage (`approval.requested`), Ergebnis
 * (`tool.post`/`tool.error`) und Ablehnung (`approval.blocked`). Alle Berichte
 * zählen auf dieser gemeinsamen Grundlage, damit dieselbe Aktion überall einmal
 * vorkommt und überall denselben Ausgang trägt.
 *
 * Der Ausgang wird nur genannt, wenn ein Ereignis ihn belegt. Lehnt eine Person im
 * Dialog von Claude Code ab, läuft danach kein Hook. Deshalb steht dort „kein
 * Ergebnis aufgezeichnet“ und keine Vermutung.
 *
 * Reines Modul ohne I/O, linear in der Zahl der Ereignisse.
 */

import { createHash } from 'node:crypto';

import { CLAUDE_AGENT_NAME } from './adapter-coverage.js';
import { canonicalJson } from './canonical.js';
import {
  POLICY_ACTIONS,
  RISK_LEVELS,
  type AuditEvent,
  type PolicyAction,
  type RiskLevel,
} from './schema.js';

/** Belegter Ausgang einer Aktion. */
export type ActionOutcome =
  /** Ein Ergebnis liegt vor. */
  | 'executed'
  /** Ein Ergebnis liegt vor, das Werkzeug meldete einen Fehler. */
  | 'failed'
  /** AuditWall hat dem Agenten die Ausführung untersagt; es gibt kein Ergebnis. */
  | 'blocked'
  /** Der Agent hat eine Ablehnung gemeldet; es gibt kein Ergebnis. */
  | 'denied'
  /** Kein Ergebnis aufgezeichnet. */
  | 'unknown';

/** Entscheidung der Regeln vor der Ausführung. */
export interface ActionDecision {
  action: PolicyAction;
  /** Hat der Agent `ask` oder `block` als bindende Antwort erhalten? */
  enforced: boolean;
}

/** Eine Aktion mit allen zugehörigen Ereignissen. */
export interface ActionRecord {
  /** Aussagekräftigstes Ereignis: Ergebnis vor Planung vor Freigabe vor Prüfung. */
  event: AuditEvent;
  /** Alle zugehörigen Ereignisse in der aufgezeichneten Reihenfolge. */
  events: AuditEvent[];
  /** Höchste Bewertung unter den Ereignissen, mit den Signalen aller Ereignisse. */
  risk: AuditEvent['risk'];
  outcome: ActionOutcome;
  /** Bitte um Freigabe vor der Ausführung, soweit aufgezeichnet. */
  approval: 'none' | 'requested' | 'granted';
  /** Entscheidung vor der Ausführung; `null`, wenn keine aufgezeichnet ist. */
  decision: ActionDecision | null;
}

/** Zusatzangaben für Akten aus älteren Fassungen. */
export interface SummarizeActionsOptions {
  /**
   * Geparste Zeilen aus `policy-decisions.jsonl`. Ältere Akten führen die Aktion der
   * Entscheidung nur dort und nicht am Ereignis.
   */
  policyDecisions?: readonly unknown[];
}

/** Risikostufen, ab denen eine Aktion als auffällig gilt. */
export const ELEVATED_RISK_LEVELS: ReadonlySet<RiskLevel> = new Set<RiskLevel>([
  'medium',
  'high',
  'critical',
]);

const TOOL_EVENTS: ReadonlySet<string> = new Set(['tool.pre', 'tool.post', 'tool.error']);

/**
 * Ist das Ereignis eine Bitte um Freigabe mit offenem Ausgang?
 *
 * Ältere Akten von Claude Code tragen dafür `approval.blocked`, weil der Hook
 * `PermissionRequest` so übersetzt wurde. Echte Ablehnungen führen die Kennung des
 * Aufrufs, die `PermissionRequest` nicht liefert.
 */
export function isApprovalRequest(event: AuditEvent): boolean {
  return (
    event.event_type === 'approval.requested' ||
    (event.event_type === 'approval.blocked' &&
      event.agent.name === CLAUDE_AGENT_NAME &&
      event.tool?.use_id === undefined)
  );
}

/** Ist das Ereignis eine gemeldete Ablehnung? */
export function isApprovalDenial(event: AuditEvent): boolean {
  return event.event_type === 'approval.blocked' && !isApprovalRequest(event);
}

/** Aktion je Werkzeug-Ereignis aus den Zeilen von `policy-decisions.jsonl`. */
function aktionenAusZeilen(zeilen: readonly unknown[]): Map<string, PolicyAction> {
  const jeEreignis = new Map<string, PolicyAction>();
  for (const zeile of zeilen) {
    if (typeof zeile !== 'object' || zeile === null || Array.isArray(zeile)) continue;
    const { event_id: id, aktion } = zeile as Record<string, unknown>;
    const bekannt = POLICY_ACTIONS.find((a) => a === aktion);
    if (typeof id === 'string' && bekannt !== undefined) jeEreignis.set(id, bekannt);
  }
  return jeEreignis;
}

interface Gruppe {
  events: AuditEvent[];
  /** Noch ohne Ergebnis und ohne gemeldete Ablehnung. */
  offen: boolean;
  freigabe: ActionRecord['approval'];
  abgelehnt: boolean;
  ergebnis: 'executed' | 'failed' | null;
  entscheidung: ActionDecision | null;
}

/** Vergleichswert eines Aufrufs ohne Kennung: Werkzeug und (redigierte) Eingabe. */
function aufrufSchluessel(event: AuditEvent): string | null {
  if (event.tool === undefined) return null;
  return createHash('sha256')
    .update(event.tool.name)
    .update('\n')
    .update(canonicalJson(event.tool.input_redacted))
    .digest('hex');
}

function istLeereEingabe(event: AuditEvent): boolean {
  const eingabe = event.tool?.input_redacted;
  return (
    eingabe === null ||
    (typeof eingabe === 'object' && !Array.isArray(eingabe) && Object.keys(eingabe).length === 0)
  );
}

/** Ordnet Ereignisse der Reihe nach ihrer Aktion zu. */
class Zuordnung {
  readonly gruppen: Gruppe[] = [];
  private readonly nachKennung = new Map<string, Gruppe>();
  private readonly nachAufruf = new Map<string, Gruppe[]>();
  private readonly offenNachWerkzeug = new Map<string, Set<Gruppe>>();
  private readonly nachEreignis = new Map<string, Gruppe>();
  private readonly nachZeitpunkt = new Map<string, Gruppe>();

  neu(event: AuditEvent): Gruppe {
    const gruppe: Gruppe = {
      events: [],
      offen: true,
      freigabe: 'none',
      abgelehnt: false,
      ergebnis: null,
      entscheidung: null,
    };
    this.gruppen.push(gruppe);
    this.aufnehmen(gruppe, event);
    return gruppe;
  }

  aufnehmen(gruppe: Gruppe, event: AuditEvent): void {
    gruppe.events.push(event);
    this.nachEreignis.set(event.event_id, gruppe);
    if (TOOL_EVENTS.has(event.event_type)) this.nachZeitpunkt.set(event.time.observed_at, gruppe);
    if (event.tool === undefined) return;
    if (event.tool.use_id !== undefined) this.nachKennung.set(event.tool.use_id, gruppe);
    if (gruppe.events.length > 1) return;
    const schluessel = aufrufSchluessel(event);
    if (schluessel === null) return;
    const liste = this.nachAufruf.get(schluessel);
    if (liste === undefined) this.nachAufruf.set(schluessel, [gruppe]);
    else liste.push(gruppe);
    const offene = this.offenNachWerkzeug.get(event.tool.name) ?? new Set<Gruppe>();
    offene.add(gruppe);
    this.offenNachWerkzeug.set(event.tool.name, offene);
  }

  abschliessen(gruppe: Gruppe): void {
    gruppe.offen = false;
    const werkzeug = gruppe.events[0]?.tool?.name;
    if (werkzeug !== undefined) this.offenNachWerkzeug.get(werkzeug)?.delete(gruppe);
  }

  /** Die offene Aktion, zu der ein Ereignis nach der Planung gehört. */
  passende(event: AuditEvent): Gruppe | undefined {
    const kennung = event.tool?.use_id;
    if (kennung !== undefined) {
      const bekannt = this.nachKennung.get(kennung);
      if (bekannt !== undefined) return bekannt;
    }
    const passt = (g: Gruppe): boolean => {
      const andere = g.events.find((e) => e.tool?.use_id !== undefined)?.tool?.use_id;
      return g.offen && (kennung === undefined || andere === undefined || andere === kennung);
    };
    const schluessel = aufrufSchluessel(event);
    const liste = schluessel === null ? undefined : this.nachAufruf.get(schluessel);
    // Die jüngste offene Aktion: Eine frühere mit gleicher Eingabe blieb ohne Ergebnis.
    while (liste !== undefined && liste.length > 0) {
      const letzte = liste[liste.length - 1];
      if (letzte !== undefined && passt(letzte)) return letzte;
      if (letzte?.offen === true) break;
      liste.pop();
    }
    // Manche Agenten wiederholen die Eingabe beim Ergebnis nicht. Eindeutig ist das
    // nur, wenn genau ein Aufruf dieses Werkzeugs offen ist.
    if (event.tool === undefined || !istLeereEingabe(event)) return undefined;
    const offene = this.offenNachWerkzeug.get(event.tool.name);
    if (offene?.size !== 1) return undefined;
    return [...offene].find(passt);
  }

  /** Die Aktion, über die eine Regelprüfung entschieden hat. */
  gepruefte(event: AuditEvent): { gruppe: Gruppe; geprueft: AuditEvent } | undefined {
    const verweis = event.policy?.event_ref;
    const gruppe =
      verweis !== undefined
        ? this.nachEreignis.get(verweis)
        : this.nachZeitpunkt.get(event.time.observed_at);
    const geprueft = gruppe?.events.findLast(
      (e) =>
        TOOL_EVENTS.has(e.event_type) &&
        (verweis !== undefined
          ? e.event_id === verweis
          : e.time.observed_at === event.time.observed_at),
    );
    return gruppe === undefined || geprueft === undefined ? undefined : { gruppe, geprueft };
  }
}

const RANG: Record<string, number> = {
  'tool.post': 4,
  'tool.error': 4,
  'tool.pre': 3,
  'approval.requested': 2,
  'approval.granted': 2,
  'approval.blocked': 2,
};

function repraesentant(events: readonly AuditEvent[], erstes: AuditEvent): AuditEvent {
  let bestes = erstes;
  for (const event of events) {
    if ((RANG[event.event_type] ?? 1) > (RANG[bestes.event_type] ?? 1)) bestes = event;
  }
  return bestes;
}

function hoechstesRisiko(events: readonly AuditEvent[], erstes: AuditEvent): AuditEvent['risk'] {
  const rang = (e: AuditEvent): number => RISK_LEVELS.indexOf(e.risk.level);
  let schwerstes = erstes;
  for (const event of events) {
    const unterschied = rang(event) - rang(schwerstes);
    if (unterschied > 0 || (unterschied === 0 && event.risk.score > schwerstes.risk.score)) {
      schwerstes = event;
    }
  }
  const signale = new Set(schwerstes.risk.signals);
  for (const event of events) for (const signal of event.risk.signals) signale.add(signal);
  return { ...schwerstes.risk, signals: [...signale] };
}

function ausgang(gruppe: Gruppe): ActionOutcome {
  if (gruppe.ergebnis !== null) return gruppe.ergebnis;
  if (gruppe.abgelehnt) return 'denied';
  if (gruppe.entscheidung?.action === 'block' && gruppe.entscheidung.enforced) return 'blocked';
  return 'unknown';
}

/**
 * Fasst Ereignisse zu Aktionen zusammen, geordnet nach dem ersten Ereignis.
 *
 * Zusammengehöriges wird über die Kennung des Aufrufs erkannt. Fehlt sie (Freigaben,
 * andere Agenten, ältere Akten), zählt die jüngste offene Aktion mit gleichem
 * Werkzeug und gleicher Eingabe.
 */
export function summarizeActions(
  events: readonly AuditEvent[],
  options: SummarizeActionsOptions = {},
): ActionRecord[] {
  const ausZeilen = aktionenAusZeilen(options.policyDecisions ?? []);
  const zuordnung = new Zuordnung();
  const anfuegen = (event: AuditEvent): Gruppe => {
    const gruppe = zuordnung.passende(event);
    if (gruppe === undefined) return zuordnung.neu(event);
    zuordnung.aufnehmen(gruppe, event);
    return gruppe;
  };

  for (const event of events) {
    switch (event.event_type) {
      case 'tool.pre':
        zuordnung.neu(event);
        break;
      case 'tool.post':
      case 'tool.error': {
        const gruppe = anfuegen(event);
        gruppe.ergebnis = event.event_type === 'tool.post' ? 'executed' : 'failed';
        zuordnung.abschliessen(gruppe);
        break;
      }
      case 'approval.requested':
      case 'approval.granted':
      case 'approval.blocked': {
        const gruppe = anfuegen(event);
        if (event.event_type === 'approval.granted') {
          gruppe.freigabe = 'granted';
        } else if (isApprovalRequest(event)) {
          if (gruppe.freigabe === 'none') gruppe.freigabe = 'requested';
        } else {
          gruppe.abgelehnt = true;
          zuordnung.abschliessen(gruppe);
        }
        break;
      }
      case 'policy.decision': {
        const treffer = zuordnung.gepruefte(event);
        const gruppe = treffer?.gruppe ?? zuordnung.neu(event);
        if (treffer !== undefined) zuordnung.aufnehmen(gruppe, event);
        // Eine Prüfung nach der Ausführung bewertet das Ergebnis. Den Ausgang der
        // Aktion ändert sie nicht mehr.
        if (treffer !== undefined && treffer.geprueft.event_type !== 'tool.pre') break;
        const aktion =
          event.policy?.action ??
          (treffer === undefined ? undefined : ausZeilen.get(treffer.geprueft.event_id));
        if (aktion === undefined) break;
        gruppe.entscheidung = {
          action: aktion,
          enforced:
            event.policy?.enforced ??
            (event.agent.name === CLAUDE_AGENT_NAME && (aktion === 'ask' || aktion === 'block')),
        };
        if (aktion === 'ask' && gruppe.entscheidung.enforced && gruppe.freigabe === 'none') {
          gruppe.freigabe = 'requested';
        }
        break;
      }
      default:
        // Übrige Ereignisse sind nur dann eine eigene Aktion, wenn sie auffällig sind.
        if (ELEVATED_RISK_LEVELS.has(event.risk.level)) zuordnung.neu(event);
        break;
    }
  }

  return zuordnung.gruppen.flatMap((gruppe) => {
    const erstes = gruppe.events[0];
    if (erstes === undefined) return [];
    return [
      {
        event: repraesentant(gruppe.events, erstes),
        events: gruppe.events,
        risk: hoechstesRisiko(gruppe.events, erstes),
        outcome: ausgang(gruppe),
        approval: gruppe.freigabe,
        decision: gruppe.entscheidung,
      },
    ];
  });
}

/** Verlangte eine Regel die Sperre, ohne dass die Aktion nachweislich unterblieb? */
export function isUnenforcedBlock(action: ActionRecord): boolean {
  return action.decision?.action === 'block' && !wasPrevented(action);
}

/** Kam die Aktion nachweislich nicht zur Ausführung? */
export function wasPrevented(action: ActionRecord): boolean {
  return action.outcome === 'blocked' || action.outcome === 'denied';
}

/** Beruht der Eintrag nur auf einer Feststellung, ohne Werkzeugaufruf und Freigabe? */
export function isObservation(action: ActionRecord): boolean {
  return action.events.every((e) => e.tool === undefined && !e.event_type.startsWith('approval.'));
}

/** Deutscher Klartext zum Ausgang einer Aktion. */
export function describeOutcome(action: ActionRecord): string {
  switch (action.outcome) {
    case 'blocked':
      return 'von AuditWall gesperrt, nicht ausgeführt';
    case 'denied':
      return 'abgelehnt, nicht ausgeführt';
    case 'executed':
    case 'failed': {
      const ende = action.outcome === 'failed' ? ', mit Fehler beendet' : '';
      if (isUnenforcedBlock(action)) return `trotz Sperrregel ausgeführt${ende}`;
      return `${action.approval === 'none' ? 'ausgeführt' : 'nach Rückfrage ausgeführt'}${ende}`;
    }
    case 'unknown':
      if (isObservation(action)) return 'von AuditWall festgestellt';
      if (isUnenforcedBlock(action)) {
        return 'Sperrregel griff ohne Wirkung, kein Ergebnis aufgezeichnet';
      }
      if (action.approval === 'granted') return 'freigegeben, kein Ergebnis aufgezeichnet';
      return action.approval === 'requested'
        ? 'Freigabe angefragt, kein Ergebnis aufgezeichnet'
        : 'kein Ergebnis aufgezeichnet';
  }
}
