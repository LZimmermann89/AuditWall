/**
 * Reine Filter- und Hervorhebungs-Helfer der Session-Timeline.
 *
 * ohne Preact-/DOM-Abhängigkeit, damit Filterung, Sortierung und die
 * Hervorhebung riskanter/geblockter Aktionen als reine Funktionen unter vitest
 * testbar sind.
 */

import type { EventItem, RiskLevel } from '../shared/types.js';

/** Risikostufen aufsteigend (Index = Rang) — Spiegel von RISK_LEVELS. */
export const RISK_ORDER: readonly RiskLevel[] = ['none', 'low', 'medium', 'high', 'critical'];

/** Rang einer Risikostufe (0 = keins … 4 = kritisch). */
export function risikoRang(level: RiskLevel): number {
  const idx = RISK_ORDER.indexOf(level);
  return idx < 0 ? 0 : idx;
}

/** Filter der Timeline: Ereignistyp (exakt) und Mindestrisiko. `null` = kein Filter. */
export interface TimelineFilter {
  /** Exakter Ereignistyp oder `null` für alle Typen. */
  typ: string | null;
  /** Mindest-Risikostufe oder `null` für alle Stufen. */
  minRisiko: RiskLevel | null;
}

/** Leerer Filter (zeigt alle Ereignisse). */
export const KEIN_FILTER: TimelineFilter = { typ: null, minRisiko: null };

/**
 * Hebt ein Ereignis deutlich hervor, wenn eine Regel gegriffen hat oder es ein
 * hohes/kritisches Risiko trägt (riskante/geblockte Aktionen müssen sofort
 * auffallen). Eine Regelprüfung ohne Befund gibt es zu jedem Werkzeugaufruf; sie
 * bleibt unauffällig.
 */
export function istHervorgehoben(event: EventItem): boolean {
  return (
    (event.eventType === 'policy.decision' && event.riskLevel !== 'none') ||
    event.riskLevel === 'high' ||
    event.riskLevel === 'critical'
  );
}

/** Gehört das Ereignis zu einer Aktion, die gesperrt oder abgelehnt wurde? */
export function istGeblockt(event: EventItem): boolean {
  return event.actionPrevented;
}

/**
 * Filtert Ereignisse nach Typ (exakt) und Mindestrisiko (>=). Die Reihenfolge
 * bleibt erhalten (die Timeline liefert bereits chronologisch sortierte Events).
 */
export function filterEvents(events: readonly EventItem[], filter: TimelineFilter): EventItem[] {
  const minRang = filter.minRisiko === null ? 0 : risikoRang(filter.minRisiko);
  return events.filter((event) => {
    if (filter.typ !== null && event.eventType !== filter.typ) {
      return false;
    }
    return risikoRang(event.riskLevel) >= minRang;
  });
}

/**
 * Liefert die in den Ereignissen vorkommenden Typen, alphabetisch sortiert und
 * ohne Dubletten — als Optionen für das Typ-Filtermenü.
 */
export function ereignisTypen(events: readonly EventItem[]): string[] {
  const menge = new Set<string>();
  for (const e of events) {
    menge.add(e.eventType);
  }
  return [...menge].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** Zählt die Ereignisse je Risikostufe (für eine Kurzübersicht/Statistik). */
export function risikoVerteilung(events: readonly EventItem[]): Record<RiskLevel, number> {
  const verteilung: Record<RiskLevel, number> = {
    none: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  };
  for (const e of events) {
    verteilung[e.riskLevel] += 1;
  }
  return verteilung;
}
