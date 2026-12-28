/**
 * adapter-coverage.ts — Erfassungsgrad pro Agent-Adapter.
 *
 * Dieses Modul beschreibt belegbar, WELCHE Ereignisse ein Adapter tatsächlich
 * erfassen kann und welche NICHT — und warum. Es ist die zentrale Quelle für die
 * Erfassungsgrad-Hinweise in `session.md` (pro Session) und in der Beleg-Ansicht
 * (pro Adapter). Kein erfundener Wert: Die Adapter-Identität kommt
 * aus `manifest.session.agent.name`, die real erfassten Ereignisarten aus den
 * tatsächlich protokollierten Events (siehe {@link session-md.ts}).
 *
 * Jeder Agent liefert unterschiedlich viel. Die Texte nennen je Agent, was fehlt, und
 * dürfen nie mehr behaupten, als sein Adapter belegt. Das Modul ist rein (kein I/O) und
 * daher direkt prüfbar.
 */

/** Agent-Kennung, wie sie im Manifest / in den Events gespeichert ist. */
export const CLAUDE_AGENT_NAME = 'claude-code';
/** Agent-Kennung des Codex-Adapters. */
export const CODEX_AGENT_NAME = 'codex';
/** Agent-Kennung des Gemini-CLI-Adapters. */
export const GEMINI_AGENT_NAME = 'gemini-cli';
/** Agent-Kennung des Aider-Adapters. */
export const AIDER_AGENT_NAME = 'aider';

const SPERRBAR: ReadonlySet<string> = new Set([
  CLAUDE_AGENT_NAME,
  CODEX_AGENT_NAME,
  GEMINI_AGENT_NAME,
]);

/**
 * Kann AuditWall bei diesem Agenten einen Aufruf vor der Ausführung sperren? Bei Aider
 * liest AuditWall erst hinterher mit und hält das Ergebnis der Regeln nur fest.
 */
export function canEnforcePolicy(agentName: string): boolean {
  return SPERRBAR.has(agentName);
}

/**
 * Erfassungsgrad-Beschreibung eines Adapters. `erfasst`/`nichtErfasst`
 * sind belegbare Aufzählungen; `hinweis` ist ein einzelner deutscher Absatz für
 * `session.md` und die Beleg-Ansicht; `kurz` ist eine knappe Ein-Zeilen-Fassung.
 */
export interface AdapterCoverage {
  /** Agent-Kennung (wie gespeichert), z. B. `codex` oder `claude-code`. */
  agent: string;
  /** Menschenlesbares Label, z. B. „Codex" oder „Claude Code". */
  label: string;
  /** Ereignisarten/-kategorien, die der Adapter belegbar erfasst. */
  erfasst: readonly string[];
  /** Ereignisarten/-kategorien, die der Adapter NICHT verlässlich erfasst (mit Grund). */
  nichtErfasst: readonly string[];
  /** Ausführlicher, Hinweis (ein Absatz) für Beleg-Ansicht/`session.md`. */
  hinweis: string;
  /** Knappe Ein-Zeilen-Fassung (z. B. für die Adapter-Zeile der Beleg-Ansicht). */
  kurz: string;
}

const CLAUDE_COVERAGE: AdapterCoverage = {
  agent: CLAUDE_AGENT_NAME,
  label: 'Claude Code',
  erfasst: [
    'Session-Start und -Ende',
    'User-Prompts',
    'Assistant-Antworten (Stop-Hook)',
    'Tool-Aufrufe vor und nach der Ausführung',
    'Entscheidungen der Policy vor der Ausführung (PreToolUse)',
    'Bitten um Freigabe und Ablehnungen durch den Auto-Modus',
  ],
  nichtErfasst: [
    'die Antwort einer Person im Freigabe-Dialog (Claude Code meldet sie nicht; belegt ist nur, ob die Aktion danach lief)',
    'die internen „Gedanken" des Modells (sie sind nicht beobachtbar)',
    'Folgen im Betriebssystem, zu denen Claude Code keinen Hook auslöst',
  ],
  hinweis:
    'Claude-Code-Hooks liefern den Lebenszyklus weitgehend vollständig (Session, Prompts, ' +
    'Assistant-Antworten, Tool-Aufrufe vor/nach Ausführung, Policy-Entscheidungen). Die ' +
    'internen „Gedanken" des Modells und Folgen im Betriebssystem, zu denen kein Hook ' +
    'auslöst, fehlen. AuditWall behauptet deshalb keine Vollständigkeit.',
  kurz: 'Vollständiger Lebenszyklus über Command-Hooks (Prompts, Tool-Aufrufe, Policy). Die „Gedanken" des Modells fehlen.',
};

const CODEX_COVERAGE: AdapterCoverage = {
  agent: CODEX_AGENT_NAME,
  label: 'Codex',
  erfasst: [
    'Session-Start und -Ende',
    'User-Prompts',
    'letzte sichtbare Antwort eines Zugs (Stop-Hook)',
    'Tool-Aufrufe vor und nach der Ausführung (Bash, apply_patch, MCP- und lokale Funktionswerkzeuge)',
    'Entscheidungen der Policy vor der Ausführung; Sperren setzt Codex um',
    'Bitten um Freigabe sowie Start und Ende von Subagenten',
  ],
  nichtErfasst: [
    'alles, solange der Nutzer den Hooks in Codex nicht mit `/hooks` vertraut hat',
    'der Exit-Code von Shell-Befehlen (Codex liefert nur die Ausgabe, ein gescheiterter Befehl ist daran nicht zu erkennen)',
    'das Ergebnis von Werkzeugen, die in Codex selbst gescheitert sind, und von Patches, die das Modell über die Shell schreibt',
    'die Antwort einer Person im Freigabe-Dialog',
    'Werkzeuge, die beim Anbieter laufen, etwa die Websuche',
    'spätere Eingaben an ein Programm, das Codex bereits gestartet hat und weiterlaufen lässt',
    'die internen „Gedanken" des Modells',
  ],
  hinweis:
    'Codex-Hooks liefern Session, Prompts, sichtbare Antworten, Tool-Aufrufe und Bitten um ' +
    'Freigabe. Sie laufen erst, wenn der Nutzer ihnen in Codex mit `/hooks` vertraut hat. Zu ' +
    'Shell-Befehlen fehlt der Exit-Code, und Werkzeuge beim Anbieter (Websuche) erscheinen ' +
    'nicht. Sperren setzt Codex vor der Ausführung um. Eine Rückfrage kann ein Hook dort nicht ' +
    'auslösen: Codex zeigt eine Warnung, danach gelten seine eigenen Freigaberegeln.',
  kurz: 'Session, Prompts, Antworten, Tool-Aufrufe und Freigabebitten; ohne Exit-Codes und Websuche. Sperren wirken, Rückfragen erscheinen nur als Warnung.',
};

const GEMINI_COVERAGE: AdapterCoverage = {
  agent: GEMINI_AGENT_NAME,
  label: 'Gemini CLI',
  erfasst: [
    'Session-Start und -Ende',
    'User-Prompts und sichtbare Endantworten',
    'Tool-Aufrufe vor und nach der Ausführung, auch gescheiterte',
    'Entscheidungen der Policy vor der Ausführung; Sperren und Rückfragen setzt Gemini CLI um',
  ],
  nichtErfasst: [
    'eine Kennung je Tool-Aufruf (Planung und Ergebnis werden über Werkzeug und Eingabe zugeordnet)',
    'Bitten um Freigabe und die Antwort einer Person darauf',
    'Subagenten- und Aufgaben-Ereignisse',
    'die internen „Gedanken" des Modells',
  ],
  hinweis:
    'Hooks von Gemini CLI liefern Session, Prompts, sichtbare Antworten und Tool-Aufrufe. Eine ' +
    'Kennung je Aufruf fehlt; Planung und Ergebnis werden deshalb über Werkzeug und Eingabe ' +
    'zugeordnet. Bitten um Freigabe meldet Gemini CLI nicht. Sperren wirken vor der Ausführung. ' +
    'Rückfragen setzen Fassungen ab März 2026 um, ältere fahren nach ihren eigenen Regeln fort.',
  kurz: 'Session, Prompts, Antworten und Tool-Aufrufe; ohne Aufrufkennung und Freigabebitten. Sperren und Rückfragen wirken.',
};

const AIDER_COVERAGE: AdapterCoverage = {
  agent: AIDER_AGENT_NAME,
  label: 'Aider',
  erfasst: ['Session-Start und -Ende', 'dass und wann eine Antwort des Modells kam, samt Modell'],
  nichtErfasst: [
    'Prompts, Antworttexte, Tool-Aufrufe und Kommandos',
    'Entscheidungen vor der Ausführung (Aider hat keine Hooks; gelesen wird sein Protokoll hinterher)',
  ],
  hinweis:
    'Aider hat keine Hooks. AuditWall liest nachträglich sein Analyseprotokoll ein und kennt ' +
    'daraus nur Beginn, Ende und die Zeitpunkte der Modellantworten. Prompts, Texte, Tool-Aufrufe ' +
    'und Kommandos fehlen, und AuditWall kann nichts sperren.',
  kurz: 'Nur Beginn, Ende und Zeitpunkte der Antworten, nachträglich eingelesen. Keine Tool-Aufrufe, keine Sperren.',
};

/** Fallback für unbekannte/künftige Adapter — als „nicht bewertet". */
function genericCoverage(agent: string): AdapterCoverage {
  const label = agent.trim() === '' ? 'unbekannter Adapter' : agent;
  return {
    agent,
    label,
    erfasst: [],
    nichtErfasst: ['Der Erfassungsgrad dieses Adapters ist nicht hinterlegt.'],
    hinweis:
      `Für den Adapter „${label}" ist kein geprüfter Erfassungsgrad hinterlegt. ` +
      'AuditWall macht dazu keine Angabe.',
    kurz: 'Erfassungsgrad nicht hinterlegt: keine Aussage.',
  };
}

/**
 * Liefert die Erfassungsgrad-Beschreibung für einen Agent-Namen
 * (belegbar aus `manifest.session.agent.name`). Unbekannte Namen erhalten eine
 * neutrale „nicht bewertet"-Beschreibung — nie eine erfundene Abdeckung.
 */
export function adapterCoverage(agentName: string): AdapterCoverage {
  switch (agentName) {
    case CODEX_AGENT_NAME:
      return CODEX_COVERAGE;
    case CLAUDE_AGENT_NAME:
      return CLAUDE_COVERAGE;
    case GEMINI_AGENT_NAME:
      return GEMINI_COVERAGE;
    case AIDER_AGENT_NAME:
      return AIDER_COVERAGE;
    default:
      return genericCoverage(agentName);
  }
}
