/**
 * Reine Formatierungs-Helfer des Renderers (deutsche UI-Strings).
 *
 * ohne Preact-/DOM-Abhängigkeit, damit diese Funktionen unter vitest
 * als reine Funktionen getestet werden können (ohne Electron-Fenster, ohne
 * jsdom).
 */

import type { RiskLevel } from '../shared/types.js';

/** Deutsche Beschriftung einer Risikostufe. */
export function risikoLabel(level: RiskLevel): string {
  switch (level) {
    case 'none':
      return 'keins';
    case 'low':
      return 'niedrig';
    case 'medium':
      return 'mittel';
    case 'high':
      return 'hoch';
    case 'critical':
      return 'kritisch';
  }
}

/** CSS-Klasse für das Risiko-Badge einer Stufe. */
export function risikoKlasse(level: RiskLevel): string {
  return `badge badge--risk-${level}`;
}

/**
 * Formatiert einen ISO-UTC-Zeitstempel als „YYYY-MM-DD HH:MM:SS UTC".
 * Unvollständige Werte werden unverändert zurückgegeben (fail-safe).
 */
export function formatZeit(iso: string): string {
  if (iso.length < 19 || iso[10] !== 'T') {
    return iso;
  }
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

/** „ja" / „nein" für einen booleschen Wert. */
export function jaNein(wert: boolean): string {
  return wert ? 'ja' : 'nein';
}

/** Deutscher Status der Hash-Kette. */
export function kettenStatus(valid: boolean): string {
  return valid ? 'gültig' : 'ungültig';
}

/** CSS-Klasse für einen gültig/ungültig-Status. */
export function statusKlasse(gut: boolean): string {
  return gut ? 'status status--ok' : 'status status--fehler';
}

/** Kurze deutsche Beschriftung eines Event-Typs. */
export function eventTypLabel(typ: string): string {
  const map: Record<string, string> = {
    'session.start': 'Session-Start',
    'session.end': 'Session-Ende',
    'prompt.user': 'Nutzer-Prompt',
    'assistant.message': 'Assistenz-Nachricht',
    'assistant.reasoning': 'Reasoning (Modell-Ausgabe)',
    'tool.pre': 'Werkzeug (vorher)',
    'tool.post': 'Werkzeug (nachher)',
    'tool.error': 'Werkzeug-Fehler',
    'policy.decision': 'Policy-Entscheidung',
    'redaction.applied': 'Redaktion angewendet',
    'export.created': 'Export erstellt',
    'subagent.start': 'Subagent-Start',
    'subagent.stop': 'Subagent-Stopp',
    'task.created': 'Aufgabe erstellt',
    'task.completed': 'Aufgabe erledigt',
    'approval.requested': 'Freigabe angefragt',
    'approval.granted': 'Freigabe erteilt',
    'approval.blocked': 'Freigabe abgelehnt',
  };
  return map[typ] ?? typ;
}
