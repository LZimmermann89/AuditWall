/**
 * Deterministisches, regelbasiertes Erklärungs-Regelwerk.
 *
 * Jede Regel besteht aus `{id, matcher, render}` und wird in fester
 * Reihenfolge geprüft — die erste passende Regel gewinnt. Die letzte Regel
 * (`fallback`) passt immer. Alle Formulierungen sind ausschließlich
 * belegbasiert („laut Tool-Beschreibung“, „Exit-Code 0“) und spekulieren
 * niemals über Motive oder „Gedanken“ des Modells.
 */

import { toolKind, type StartSource, type ToolKind } from '@auditwall/audit-store';

import type { ExplainInput, Explanation, ExplanationSource, ExplanationTemplate } from './types.js';

/** Maximale Länge der Kommando-Vorschau in Erklärungssätzen. */
const MAX_COMMAND_PREVIEW = 100;

/** Normalisiert ein Kommando für Matching und Anzeige (Whitespace zu Leerzeichen). */
function normalizeCommand(command: string): string {
  return command.replace(/\s+/g, ' ').trim();
}

/** Kürzt ein Kommando deterministisch für die Anzeige im Erklärungssatz. */
function shortCommand(command: string): string {
  const normalized = normalizeCommand(command);
  if (normalized.length <= MAX_COMMAND_PREVIEW) {
    return normalized;
  }
  return `${normalized.slice(0, MAX_COMMAND_PREVIEW - 1)}…`;
}

/**
 * Positionen, an denen ein Binärname als „Kommando-Anfang“ gilt:
 * Zeilenanfang, nach Shell-Separatoren (`;`, `&`, `|`, `(`) oder nach
 * Wrappern wie `sudo`/`npx`. Verhindert Fehltreffer auf bloße Argumente
 * (z. B. zählt `jest` in `npm install jest` nicht als Testlauf).
 */
const CMD_START = String.raw`(?:^|[;&|(]\s*|\b(?:sudo|npx|time|xargs)\s+)`;

function commandRegex(body: string): RegExp {
  return new RegExp(`${CMD_START}(?:${body})`);
}

const PATTERNS = {
  test: commandRegex(
    String.raw`(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?test(?::[\w-]+)?\b|vitest\b|jest\b|pytest\b|py\.test\b|go\s+test\b|cargo\s+test\b|mocha\b`,
  ),
  lint: commandRegex(
    String.raw`(?:npm|pnpm|yarn|bun)\s+run\s+(?:lint|format)(?::[\w-]+)?\b|eslint\b|prettier\b|ruff\b|flake8\b|pylint\b|black\b|golangci-lint\b|stylelint\b|biome\b`,
  ),
  build: commandRegex(
    String.raw`(?:npm|pnpm|yarn|bun)\s+run\s+build(?::[\w-]+)?\b|tsc\b|vite\s+build\b|webpack\b|esbuild\b|rollup\b|go\s+build\b|cargo\s+build\b|make\b|mvn\b|gradlew?\b|dotnet\s+build\b`,
  ),
  install: commandRegex(
    String.raw`(?:npm|pnpm|yarn|bun)\s+(?:install|ci|add)\b|pip3?\s+install\b|poetry\s+(?:install|add)\b|cargo\s+add\b|go\s+get\b|brew\s+install\b|apt(?:-get)?\s+install\b|gem\s+install\b`,
  ),
  gitStatus: commandRegex(String.raw`git\s+(?:status|log|show|branch|remote|rev-parse|blame)\b`),
  gitDiff: commandRegex(String.raw`git\s+diff\b`),
  gitCommit: commandRegex(String.raw`git\s+commit\b`),
  gitPush: commandRegex(String.raw`git\s+push\b`),
  gitAny: commandRegex(String.raw`git\s+\S+`),
  network: commandRegex(
    String.raw`(?:curl|wget|nc|netcat|ssh|scp|sftp|rsync|ftp|telnet|ping|dig|nslookup)\b`,
  ),
  delete: commandRegex(String.raw`(?:rm|rmdir|unlink|shred)\b|find\b[^;&|]*\s-delete\b`),
  move: commandRegex(String.raw`(?:mv|rename)\b`),
  readFile: commandRegex(String.raw`(?:cat|head|tail|less|more)\b`),
  list: commandRegex(String.raw`(?:ls|ll|dir|tree|find)\b`),
  search: commandRegex(String.raw`(?:grep|rg|ag|ack)\b`),
} as const;

function commandMatches(input: ExplainInput, pattern: RegExp): boolean {
  return input.command !== undefined && pattern.test(normalizeCommand(input.command));
}

function toolIs(input: ExplainInput, art: ToolKind): boolean {
  return input.tool_name !== undefined && toolKind(input.tool_name) === art;
}

/** Formatiert Dateipfade für Erklärungssätze (maximal drei, dann Zählung). */
function formatFilePaths(paths: readonly string[]): string {
  const shown = paths
    .slice(0, 3)
    .map((p) => `„${p}“`)
    .join(', ');
  return paths.length > 3 ? `${shown} und ${paths.length - 3} weitere` : shown;
}

/** Ein Vorgang, einmal als geschehen und einmal als angefordert formulierbar. */
interface Vorgang {
  /** Womit etwas geschieht: „einen Löschbefehl“. */
  objekt: string;
  /** „ausgeführt“ */
  geschehen: string;
  /** „auszuführen“ */
  angefordert: string;
}

const AUSFUEHREN = { geschehen: 'ausgeführt', angefordert: 'auszuführen' } as const;

/**
 * Ereignisse, die keinen Erfolg belegen: Der Aufruf ist erst geplant, wartet auf eine
 * Freigabe, wurde abgelehnt oder endete mit einem Fehler.
 */
const OHNE_BELEGTEN_ERFOLG: ReadonlySet<string> = new Set([
  'tool.pre',
  'tool.error',
  'approval.requested',
  'approval.granted',
  'approval.blocked',
]);

/** Nennt nur dann einen vollzogenen Vorgang, wenn das Ereignis ihn belegt. */
function vorgangssatz(input: ExplainInput, vorgang: Vorgang, zusatz = ''): string {
  return OHNE_BELEGTEN_ERFOLG.has(input.event_type)
    ? `Die KI hat angefordert, ${vorgang.objekt} ${vorgang.angefordert}${zusatz}.`
    : `Die KI hat ${vorgang.objekt} ${vorgang.geschehen}${zusatz}.`;
}

/**
 * Ergänzt einen Erklärungssatz um die generischen Belege
 * Tool-Beschreibung und Exit-Code, sofern vorhanden.
 */
function appendEvidence(
  input: ExplainInput,
  lead: string,
  leadBasis: readonly ExplanationSource[],
): Explanation {
  const parts: string[] = [lead];
  const basis: ExplanationSource[] = [...leadBasis];
  if (input.description !== undefined && input.description.trim() !== '') {
    parts.push(`Laut Tool-Beschreibung: „${input.description.trim()}“.`);
    basis.push('tool_input.description');
  }
  if (input.exit_code !== undefined) {
    parts.push(
      input.exit_code === 0
        ? 'Der Befehl endete erfolgreich (Exit-Code 0).'
        : `Der Befehl schlug fehl (Exit-Code ${input.exit_code}).`,
    );
    basis.push('exit_code');
  }
  return { summary: parts.join(' '), basis: [...new Set(basis)] };
}

/** Baut eine Kommando-basierte Regel (Matcher über Regex, Beleg = Kommando). */
function commandRule(
  id: string,
  pattern: RegExp,
  vorgang: Vorgang,
  hinweis = '',
): ExplanationTemplate {
  return {
    id,
    matcher: (input) => commandMatches(input, pattern),
    render: (input) =>
      appendEvidence(input, `${kommandosatz(input, vorgang)}${hinweis}`, ['tool_input.command']),
  };
}

/** Vorgangssatz mit dem Kommando als Beleg in Klammern. */
function kommandosatz(input: ExplainInput, vorgang: Vorgang): string {
  return vorgangssatz(input, vorgang, ` („${shortCommand(input.command ?? '')}“)`);
}

/** Vorgang mit dem Kommando als Beleg oder, ohne passendes Kommando, mit dem Werkzeug. */
function kommandoOderWerkzeug(input: ExplainInput, pattern: RegExp, vorgang: Vorgang): Explanation {
  if (commandMatches(input, pattern)) {
    return appendEvidence(input, kommandosatz(input, vorgang), ['tool_input.command']);
  }
  const objekt = `${vorgang.objekt} mit dem Tool „${input.tool_name ?? ''}“`;
  return appendEvidence(input, vorgangssatz(input, { ...vorgang, objekt }), ['tool_name']);
}

/** Baut eine reine Event-Typ-Regel (Beleg = Event-Typ). */
function eventTypeRule(id: string, eventType: string, summary: string): ExplanationTemplate {
  return {
    id,
    matcher: (input) => input.event_type === eventType,
    render: () => ({ summary, basis: ['event_type'] }),
  };
}

/** Baut eine Regel für einen Sitzungsbeginn mit gemeldetem Anlass. */
function startRule(id: string, source: StartSource, summary: string): ExplanationTemplate {
  return {
    id,
    matcher: (input) => input.event_type === 'session.start' && input.start_source === source,
    render: () => ({ summary, basis: ['event_type', 'start.source'] }),
  };
}

/**
 * Baut eine Dateioperations-Regel: Matching über Tool-Namen und optional
 * über Shell-Kommandos; Pfade werden genannt, sofern übermittelt.
 */
function fileOperationRule(
  id: string,
  art: ToolKind,
  pattern: RegExp | undefined,
  taetigkeit: Omit<Vorgang, 'objekt'>,
): ExplanationTemplate {
  return {
    id,
    matcher: (input) =>
      toolIs(input, art) || (pattern !== undefined && commandMatches(input, pattern)),
    render: (input) => {
      const basis: ExplanationSource[] = [];
      const eineDatei: Vorgang = { objekt: 'eine Datei', ...taetigkeit };
      let lead: string;
      if (input.file_paths !== undefined && input.file_paths.length > 0) {
        const art = input.file_paths.length === 1 ? 'die Datei' : 'die Dateien';
        const objekt = `${art} ${formatFilePaths(input.file_paths)}`;
        lead = vorgangssatz(input, { objekt, ...taetigkeit });
        basis.push('file_paths');
      } else if (input.command !== undefined && input.command.trim() !== '') {
        lead = kommandosatz(input, eineDatei);
        basis.push('tool_input.command');
      } else {
        lead = vorgangssatz(input, eineDatei, ' (Pfad nicht übermittelt)');
      }
      if (toolIs(input, art)) {
        basis.push('tool_name');
      }
      return appendEvidence(input, lead, basis);
    },
  };
}

/** Fallback-Regel: passt immer, nennt Tool bzw. Event-Typ plus verfügbare Belege. */
const fallbackTemplate: ExplanationTemplate = {
  id: 'fallback',
  matcher: () => true,
  render: (input) => {
    const basis: ExplanationSource[] = [];
    let lead: string;
    if (input.tool_name !== undefined && input.tool_name.trim() !== '') {
      lead = vorgangssatz(input, { objekt: `das Tool „${input.tool_name}“`, ...AUSFUEHREN });
      basis.push('tool_name');
    } else {
      lead = `Es wurde ein Ereignis vom Typ „${input.event_type}“ aufgezeichnet.`;
      basis.push('event_type');
    }
    const available: string[] = [];
    if (input.command !== undefined && input.command.trim() !== '') {
      available.push(`Kommando „${shortCommand(input.command)}“`);
      basis.push('tool_input.command');
    }
    if (input.description !== undefined && input.description.trim() !== '') {
      available.push('Tool-Beschreibung');
      basis.push('tool_input.description');
    }
    if (input.exit_code !== undefined) {
      available.push(`Exit-Code ${input.exit_code}`);
      basis.push('exit_code');
    }
    if (input.stdout_preview !== undefined && input.stdout_preview.trim() !== '') {
      available.push('stdout-Auszug');
      basis.push('stdout');
    }
    if (input.stderr_preview !== undefined && input.stderr_preview.trim() !== '') {
      available.push('stderr-Auszug');
      basis.push('stderr');
    }
    if (input.file_paths !== undefined && input.file_paths.length > 0) {
      available.push(`Dateipfade (${formatFilePaths(input.file_paths)})`);
      basis.push('file_paths');
    }
    const summary =
      available.length > 0
        ? `${lead} Verfügbare Belege: ${available.join(', ')}.`
        : `${lead} Weitere Belege liegen nicht vor.`;
    return { summary, basis: [...new Set(basis)] };
  },
};

/**
 * Das geordnete Regelwerk. Die Reihenfolge ist Teil des Kontrakts:
 * spezifische Regeln zuerst, `fallback` garantiert als letzte Regel.
 */
export const TEMPLATES: readonly ExplanationTemplate[] = [
  startRule(
    'session-resume',
    'resume',
    'Eine frühere Agent-Sitzung wurde fortgesetzt (Ereignistyp „session.start“, Anlass „resume“).',
  ),
  startRule(
    'session-compact',
    'compact',
    'Der Agent hat das bisherige Gespräch zusammengefasst und arbeitet in derselben ' +
      'Sitzung weiter (Ereignistyp „session.start“, Anlass „compact“).',
  ),
  startRule(
    'session-clear',
    'clear',
    'Das Gespräch wurde geleert, danach begann eine neue Agent-Sitzung ' +
      '(Ereignistyp „session.start“, Anlass „clear“).',
  ),
  startRule(
    'session-fork',
    'fork',
    'Eine Agent-Sitzung wurde von einer anderen abgezweigt ' +
      '(Ereignistyp „session.start“, Anlass „fork“).',
  ),
  eventTypeRule(
    'session-start',
    'session.start',
    'Eine Agent-Sitzung wurde gestartet (Ereignistyp „session.start“).',
  ),
  eventTypeRule(
    'session-end',
    'session.end',
    'Die Agent-Sitzung wurde beendet (Ereignistyp „session.end“).',
  ),
  eventTypeRule(
    'user-prompt',
    'prompt.user',
    'Der Nutzer hat einen Prompt an die KI übermittelt (Ereignistyp „prompt.user“).',
  ),
  eventTypeRule(
    'assistant-message',
    'assistant.message',
    'Die KI hat eine sichtbare Antwort ausgegeben (Ereignistyp „assistant.message“).',
  ),
  commandRule('test-command', PATTERNS.test, { objekt: 'Tests', ...AUSFUEHREN }),
  commandRule('lint-command', PATTERNS.lint, {
    objekt: 'eine Lint-/Format-Prüfung',
    ...AUSFUEHREN,
  }),
  commandRule('build-command', PATTERNS.build, { objekt: 'einen Build-Befehl', ...AUSFUEHREN }),
  commandRule('install-command', PATTERNS.install, {
    objekt: 'eine Paketinstallation',
    ...AUSFUEHREN,
  }),
  commandRule('git-status', PATTERNS.gitStatus, {
    objekt: 'den Repository-Zustand mit Git',
    geschehen: 'abgefragt',
    angefordert: 'abzufragen',
  }),
  commandRule('git-diff', PATTERNS.gitDiff, {
    objekt: 'Änderungen mit „git diff“',
    geschehen: 'eingesehen',
    angefordert: 'einzusehen',
  }),
  commandRule('git-commit', PATTERNS.gitCommit, {
    objekt: 'einen Git-Commit',
    geschehen: 'erstellt',
    angefordert: 'zu erstellen',
  }),
  commandRule(
    'git-push',
    PATTERNS.gitPush,
    { objekt: '„git push“', ...AUSFUEHREN },
    ' Hinweis: Dieser Befehl überträgt Commits an ein entferntes Repository.',
  ),
  commandRule('git-other', PATTERNS.gitAny, { objekt: 'einen Git-Befehl', ...AUSFUEHREN }),
  {
    id: 'network-command',
    matcher: (input) => commandMatches(input, PATTERNS.network) || toolIs(input, 'network'),
    render: (input) => {
      const riskNote =
        'Hinweis: Netzwerkzugriffe können Daten mit externen Systemen austauschen (erhöhtes Risiko).';
      if (input.command !== undefined && commandMatches(input, PATTERNS.network)) {
        return appendEvidence(
          input,
          `${kommandosatz(input, { objekt: 'einen Netzwerkbefehl', ...AUSFUEHREN })} ${riskNote}`,
          ['tool_input.command'],
        );
      }
      const werkzeug: Vorgang = {
        objekt: `das Netzwerk-Tool „${input.tool_name ?? ''}“`,
        geschehen: 'verwendet',
        angefordert: 'zu verwenden',
      };
      return appendEvidence(input, `${vorgangssatz(input, werkzeug)} ${riskNote}`, ['tool_name']);
    },
  },
  commandRule('delete-operation', PATTERNS.delete, {
    objekt: 'einen Löschbefehl',
    ...AUSFUEHREN,
  }),
  commandRule('move-operation', PATTERNS.move, {
    objekt: 'Dateien',
    geschehen: 'verschoben oder umbenannt',
    angefordert: 'zu verschieben oder umzubenennen',
  }),
  fileOperationRule('file-read', 'read', PATTERNS.readFile, {
    geschehen: 'gelesen',
    angefordert: 'zu lesen',
  }),
  fileOperationRule('file-write', 'write', undefined, {
    geschehen: 'geschrieben (neu erstellt oder überschrieben)',
    angefordert: 'zu schreiben (neu zu erstellen oder zu überschreiben)',
  }),
  fileOperationRule('file-edit', 'edit', undefined, {
    geschehen: 'bearbeitet',
    angefordert: 'zu bearbeiten',
  }),
  {
    id: 'directory-listing',
    matcher: (input) => toolIs(input, 'list') || commandMatches(input, PATTERNS.list),
    render: (input) =>
      kommandoOderWerkzeug(input, PATTERNS.list, {
        objekt: 'Verzeichnisinhalte',
        geschehen: 'aufgelistet',
        angefordert: 'aufzulisten',
      }),
  },
  {
    id: 'code-search',
    matcher: (input) => toolIs(input, 'search') || commandMatches(input, PATTERNS.search),
    render: (input) =>
      kommandoOderWerkzeug(input, PATTERNS.search, {
        objekt: 'den Projektinhalt',
        geschehen: 'durchsucht',
        angefordert: 'zu durchsuchen',
      }),
  },
  {
    id: 'shell-command',
    matcher: (input) => input.command !== undefined && input.command.trim() !== '',
    render: (input) =>
      appendEvidence(input, kommandosatz(input, { objekt: 'einen Shell-Befehl', ...AUSFUEHREN }), [
        'tool_input.command',
      ]),
  },
  fallbackTemplate,
];

/**
 * Liefert die erste passende Regel für eine Eingabe.
 * Durch die Fallback-Regel gibt es immer ein Ergebnis.
 */
export function findTemplate(input: ExplainInput): ExplanationTemplate {
  return TEMPLATES.find((template) => template.matcher(input)) ?? fallbackTemplate;
}
