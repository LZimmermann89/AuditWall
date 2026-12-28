/**
 * Event-Schema 0.1.0 von AuditWall.
 *
 * Jedes beobachtete Ereignis einer Agent-Session wird auf dieses normalisierte
 * Schema abgebildet, bevor es append-only in `events.jsonl` geschrieben und in
 * die Hash-Kette aufgenommen wird. Das Schema ist strikt: unbekannte
 * Event-Typen, fehlende Pflichtfelder oder falsch formatierte Hashes werden
 * abgewiesen, damit die Beweiskette („tamper-evident") nachvollziehbar bleibt.
 *
 * Wichtig: Alle Inhaltsfelder tragen den Suffix `_redacted` — der Audit Store
 * speichert ausschließlich bereits redigierte Daten (Redaction by default). Die Redaktion selbst ist Aufgabe von `@auditwall/redactor`.
 */

import { z } from 'zod';

/** Aktuelle Version des normalisierten Event-Schemas. */
export const SCHEMA_VERSION = '0.1.0';

/** Zod-Schema, das die Schema-Version eines Events validiert. */
export const schemaVersionSchema = z.literal(SCHEMA_VERSION);

/**
 * Alle Event-Typen des Schemas 0.1.0.
 * Die Liste ist abschließend — neue Typen erfordern eine Schema-Erhöhung.
 */
export const EVENT_TYPES = [
  'session.start',
  'session.end',
  'prompt.user',
  'assistant.message',
  'tool.pre',
  'tool.post',
  'tool.error',
  'policy.decision',
  'redaction.applied',
  'export.created',
  'subagent.start',
  'subagent.stop',
  'task.created',
  'task.completed',
  'approval.requested',
  'approval.granted',
  'approval.blocked',
  // Additiv (abwärtskompatibel): vom Agenten AUSGEGEBENES Reasoning (Modell-
  // Ausgabe, z. B. Claude-„thinking"-Blöcke aus dem Transkript). WICHTIG: Das
  // ist KEIN interner Gedanke und kein Grundwahrheits-Denkprotokoll, sondern
  // selbst eine — redigierte — Modell-Ausgabe (siehe reasoningSchema). Wird nur
  // erfasst, wenn der Agent sie belegbar liefert; sonst bleibt das Feld leer.
  'assistant.reasoning',
] as const;

/** Union-Typ aller gültigen Event-Typen. */
export type EventType = (typeof EVENT_TYPES)[number];

/** Zod-Schema für den Event-Typ. */
export const eventTypeSchema = z.enum(EVENT_TYPES);

/** Risikostufen für `risk.level`. */
export const RISK_LEVELS = ['none', 'low', 'medium', 'high', 'critical'] as const;

/** Union-Typ aller Risikostufen. */
export type RiskLevel = (typeof RISK_LEVELS)[number];

/**
 * Beliebiger JSON-serialisierbarer Wert. Tool-Ein-/Ausgaben müssen dieser
 * Form entsprechen, damit die Kanonisierung (siehe `canonical.ts`)
 * deterministisch möglich ist.
 */
export type JsonValue =
  string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

/** Rekursives Zod-Schema für JSON-serialisierbare Werte. */
export const jsonValueSchema: z.ZodType<JsonValue> = z.lazy(() =>
  z.union([
    z.string(),
    z.number(),
    z.boolean(),
    z.null(),
    z.array(jsonValueSchema),
    z.record(z.string(), jsonValueSchema),
  ]),
);

/** Muster für Event-IDs: `evt_` + ULID (26 Zeichen Crockford-Base32). */
export const EVENT_ID_REGEX = /^evt_[0-9A-HJKMNP-TV-Z]{26}$/;

/** Muster für Hash-Werte der Kette: `sha256:` + 64 Hex-Zeichen (klein). */
export const SHA256_HASH_REGEX = /^sha256:[0-9a-f]{64}$/;

/** Muster für Zeitstempel: ISO 8601 in UTC (Suffix `Z`), optional mit Sekundenbruchteilen. */
export const ISO_UTC_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;

/** Zod-Schema für ISO-8601-UTC-Zeitstempel. */
export const isoUtcTimestampSchema = z
  .string()
  .regex(ISO_UTC_REGEX, 'Zeitstempel muss ISO 8601 in UTC sein (z. B. 2026-07-05T12:32:10.123Z)');

/** Agent-Identifikation (`agent`-Block). */
export const agentSchema = z.object({
  name: z.string().min(1, 'agent.name darf nicht leer sein'),
  version: z.string(),
  model: z.string(),
});

/** Session-Kontext (`session`-Block). */
export const sessionContextSchema = z.object({
  session_id: z.string().min(1, 'session.session_id darf nicht leer sein'),
  turn_id: z.string().optional(),
  transcript_path: z.string().optional(),
  cwd: z.string().min(1, 'session.cwd darf nicht leer sein'),
});

/** Zeitangaben (`time`-Block). */
export const timeSchema = z.object({
  observed_at: isoUtcTimestampSchema,
  duration_ms: z.number().int().nonnegative().optional(),
});

/** Tool-Aufruf (`tool`-Block) — Eingaben/Ausgaben liegen nur redigiert vor. */
export const toolSchema = z.object({
  name: z.string().min(1, 'tool.name darf nicht leer sein'),
  /**
   * Kennung des Werkzeugaufrufs, soweit der Agent eine liefert. Sie verbindet die
   * Ereignisse vor und nach der Ausführung zu einer Aktion.
   */
  use_id: z.string().min(1).optional(),
  input_redacted: jsonValueSchema,
  response_redacted: jsonValueSchema,
});

/** Eine Datei, die sich während einer Aktion geändert hat. */
export const gitFileChangeSchema = z.object({
  /** Pfad ab dem obersten Ordner des Git-Projekts (redigiert). */
  path: z.string(),
  change: z.enum(['created', 'modified', 'deleted']),
  /** War schon vor der Aktion geändert; ihr Diff enthält auch diesen früheren Teil. */
  changed_before: z.boolean().optional(),
});

/** Git-Kontext (`git`-Block). Felder dürfen leer sein (z. B. außerhalb eines Repos). */
export const gitSchema = z.object({
  repo_root: z.string(),
  branch: z.string(),
  head_before: z.string(),
  head_after: z.string(),
  diff_ref: z.string(),
  /**
   * Womit der Beleg vergleicht: mit dem Stand direkt vor der Aktion oder, wenn der
   * fehlt, mit dem letzten Commit. Ältere Akten ohne das Feld zeigen immer alles seit
   * dem letzten Commit.
   */
  compared_to: z.enum(['before-action', 'last-commit']).optional(),
  /** Betroffene Dateien; im Minimalmodus fehlen die Namen, es bleibt die Anzahl. */
  files: z.array(gitFileChangeSchema).optional(),
  files_total: z.number().int().nonnegative().optional(),
});

/** Risiko-Bewertung (`risk`-Block, befüllt von der Policy Engine). */
export const riskSchema = z.object({
  score: z.number().min(0),
  level: z.enum(RISK_LEVELS),
  signals: z.array(z.string()),
});

/** Aktionen, zu denen eine Policy-Entscheidung führen kann. */
export const POLICY_ACTIONS = ['allow', 'flag', 'ask', 'block'] as const;

/** Union-Typ der Policy-Aktionen. */
export type PolicyAction = (typeof POLICY_ACTIONS)[number];

/** Ausgang der Regelprüfung (`policy`-Block, nur für `policy.decision`). */
export const policySchema = z.object({
  action: z.enum(POLICY_ACTIONS),
  /**
   * `true`, wenn der Agent die Entscheidung (`ask` oder `block`) vor der
   * Ausführung als bindende Antwort erhalten hat. `false` bei Agenten ohne diesen
   * Weg und bei Prüfungen nach der Ausführung.
   */
  enforced: z.boolean(),
  /** Das Werkzeug-Ereignis, zu dem die Entscheidung gehört. */
  event_ref: z.string().regex(EVENT_ID_REGEX, 'policy.event_ref muss eine Event-ID sein'),
});

/** Anlässe, die Agenten beim Beginn einer Sitzung melden. */
export const START_SOURCES = ['startup', 'resume', 'clear', 'compact', 'fork'] as const;

/** Union-Typ der Anlässe eines Sitzungsbeginns. */
export type StartSource = (typeof START_SOURCES)[number];

/** Liest den gemeldeten Anlass; unbekannte Werte bleiben ungenannt. */
export function parseStartSource(wert: unknown): StartSource | undefined {
  return START_SOURCES.find((anlass) => anlass === wert);
}

/** Beginn oder Fortsetzung einer Sitzung (`start`-Block, nur für `session.start`). */
export const startSchema = z.object({
  source: z.enum(START_SOURCES).optional(),
  /**
   * Die abgeschlossene Akte derselben Sitzung, an die diese Akte anschließt. Der
   * Hash ihres letzten Ereignisses liegt damit in der Kette der neuen Akte: Wird
   * die frühere entfernt oder verändert, fällt das auf.
   */
  continues: z
    .object({
      folder: z.string().min(1, 'start.continues.folder darf nicht leer sein'),
      event_hash: z
        .string()
        .regex(SHA256_HASH_REGEX, 'start.continues.event_hash muss sha256:<64 Hex-Zeichen> sein'),
    })
    .optional(),
});

/** Erklärung (`explanation`-Block): nur belegbare Quellen, keine erfundenen „Gedanken". */
export const explanationSchema = z.object({
  summary: z.string(),
  basis: z.array(z.string()),
});

/** Integritätsdaten (`integrity`-Block) für die Hash-Kette. */
export const integritySchema = z.object({
  prev_event_hash: z
    .string()
    .regex(
      SHA256_HASH_REGEX,
      'integrity.prev_event_hash muss dem Muster sha256:<64 Hex-Zeichen> entsprechen',
    ),
  event_hash: z
    .string()
    .regex(
      SHA256_HASH_REGEX,
      'integrity.event_hash muss dem Muster sha256:<64 Hex-Zeichen> entsprechen',
    ),
});

/** Redigierter User-Prompt (`prompt`-Block, nur für `prompt.user`). */
export const promptSchema = z.object({
  text_redacted: z.string(),
});

/** Redigierte sichtbare Assistant-Antwort (`message`-Block, nur für `assistant.message`). */
export const messageSchema = z.object({
  text_redacted: z.string(),
});

/**
 * Redigiertes, vom Agenten AUSGEGEBENES Reasoning (`reasoning`-Block, nur für
 * `assistant.reasoning`).
 *
 * EINORDNUNG: Dieser Text
 * ist AUSSCHLIESSLICH vom Agenten ausgegebener Text — also eine MODELL-AUSGABE
 * (z. B. ein Claude-„thinking"-Content-Block aus dem Transkript). Er ist
 * ausdrücklich NICHT „der Gedanke des Modells", keine interne Chain-of-Thought
 * und kein Grundwahrheits-Denkprotokoll, sondern selbst eine — möglicherweise
 * zusammengefasste, unvollständige oder leere — Ausgabe. Er wird wie jeder
 * andere Inhalt VOR dem Speichern durch `@auditwall/redactor` redigiert
 * (`text_redacted`); Rohtext wird nie gespeichert. Liefert der Agent kein
 * belegbares Reasoning (z. B. weil das Modell die Denk-Ausgabe auslässt), wird
 * NICHTS erfunden — dann entsteht kein `assistant.reasoning`-Event.
 */
export const reasoningSchema = z.object({
  text_redacted: z.string(),
});

/**
 * Basis-Objektschema eines vollständigen Events (inklusive `integrity`).
 * Für die Typ-Kopplungen (`prompt` nur bei `prompt.user` usw.) siehe
 * `auditEventSchema` — dort sind die Zusatzprüfungen angehängt.
 */
export const auditEventBaseSchema = z.object({
  schema_version: schemaVersionSchema,
  event_id: z.string().regex(EVENT_ID_REGEX, 'event_id muss dem Muster evt_<ULID> entsprechen'),
  event_type: eventTypeSchema,
  agent: agentSchema,
  session: sessionContextSchema,
  time: timeSchema,
  prompt: promptSchema.optional(),
  message: messageSchema.optional(),
  reasoning: reasoningSchema.optional(),
  tool: toolSchema.optional(),
  git: gitSchema.optional(),
  policy: policySchema.optional(),
  start: startSchema.optional(),
  risk: riskSchema,
  explanation: explanationSchema,
  integrity: integritySchema,
});

/** Vollständiges, validiertes Audit-Event (Schema 0.1.0). */
export type AuditEvent = z.infer<typeof auditEventBaseSchema>;

/** Eine Datei, die sich während einer Aktion geändert hat. */
export type GitFileChange = z.infer<typeof gitFileChangeSchema>;

/** Event ohne `integrity`-Block — die Eingabeform vor der Hash-Berechnung. */
export type AuditEventInput = Omit<AuditEvent, 'integrity'>;

/**
 * Zusatzprüfungen, die für vollständige Events und Event-Eingaben gleichermaßen
 * gelten: `prompt` ist nur bei `prompt.user` erlaubt, `message` nur bei
 * `assistant.message`, `policy` nur bei `policy.decision`, `start` nur bei
 * `session.start`.
 */
function checkTypeSpecificBlocks(
  event: {
    event_type: EventType;
    prompt?: unknown;
    message?: unknown;
    reasoning?: unknown;
    policy?: unknown;
    start?: unknown;
  },
  ctx: z.RefinementCtx,
): void {
  if (event.prompt !== undefined && event.event_type !== 'prompt.user') {
    ctx.addIssue({
      code: 'custom',
      path: ['prompt'],
      message: 'prompt ist nur bei event_type "prompt.user" erlaubt',
    });
  }
  if (event.message !== undefined && event.event_type !== 'assistant.message') {
    ctx.addIssue({
      code: 'custom',
      path: ['message'],
      message: 'message ist nur bei event_type "assistant.message" erlaubt',
    });
  }
  if (event.reasoning !== undefined && event.event_type !== 'assistant.reasoning') {
    ctx.addIssue({
      code: 'custom',
      path: ['reasoning'],
      message: 'reasoning ist nur bei event_type "assistant.reasoning" erlaubt',
    });
  }
  if (event.policy !== undefined && event.event_type !== 'policy.decision') {
    ctx.addIssue({
      code: 'custom',
      path: ['policy'],
      message: 'policy ist nur bei event_type "policy.decision" erlaubt',
    });
  }
  if (event.start !== undefined && event.event_type !== 'session.start') {
    ctx.addIssue({
      code: 'custom',
      path: ['start'],
      message: 'start ist nur bei event_type "session.start" erlaubt',
    });
  }
}

/** Zod-Schema eines vollständigen Audit-Events (inkl. Typ-Kopplungen). */
export const auditEventSchema = auditEventBaseSchema.superRefine(checkTypeSpecificBlocks);

/** Zod-Schema einer Event-Eingabe (ohne `integrity`, inkl. Typ-Kopplungen). */
export const auditEventInputSchema = auditEventBaseSchema
  .omit({ integrity: true })
  .superRefine(checkTypeSpecificBlocks);

/** Ergebnis einer Schema-Validierung. */
export interface ValidationResult {
  valid: boolean;
  /** Deutsche Fehlerbeschreibungen (leer, wenn `valid`). */
  errors: string[];
}

function formatIssues(error: z.ZodError): string[] {
  return error.issues.map((issue) => {
    const pfad = issue.path.length > 0 ? issue.path.join('.') : '(Wurzel)';
    return `${pfad}: ${issue.message}`;
  });
}

/** Validiert ein vollständiges Event, ohne zu werfen. */
export function validateEvent(value: unknown): ValidationResult {
  const result = auditEventSchema.safeParse(value);
  if (result.success) {
    return { valid: true, errors: [] };
  }
  return { valid: false, errors: formatIssues(result.error) };
}

/** Parst ein vollständiges Event; wirft bei Verstößen einen Fehler mit deutscher Meldung. */
export function parseEvent(value: unknown): AuditEvent {
  const result = auditEventSchema.safeParse(value);
  if (!result.success) {
    throw new Error(`Ungültiges Audit-Event: ${formatIssues(result.error).join('; ')}`);
  }
  return result.data;
}

/** Parst eine Event-Eingabe (ohne `integrity`); wirft bei Verstößen einen Fehler mit deutscher Meldung. */
export function parseEventInput(value: unknown): AuditEventInput {
  const result = auditEventInputSchema.safeParse(value);
  if (!result.success) {
    throw new Error(`Ungültige Event-Eingabe: ${formatIssues(result.error).join('; ')}`);
  }
  return result.data;
}
