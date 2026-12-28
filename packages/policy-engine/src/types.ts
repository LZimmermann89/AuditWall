/**
 * Gemeinsame Typen der Policy Engine von AuditWall.
 *
 * Englische Bezeichner, deutsche Beschreibungen/Meldungen.
 *
 * Dieses Paket hat KEINE Runtime-Abhängigkeit auf andere
 * `@auditwall`-Pakete: Die Eingabetypen sind strukturell definiert, damit die
 * Engine ohne Zyklus (Adapter → Redactor → Policy) benutzbar bleibt. Die
 * Redactor-Secret-Erkennung wird als Callback ({@link SecretDetector})
 * injiziert; fehlt sie, greift ein minimaler eingebauter Detektor.
 */

/**
 * Aktionen einer einzelnen Policy-Regel.
 *
 * - `block`: Aktion soll VOR der Ausführung verhindert werden.
 * - `ask`:   Aktion erfordert eine explizite Freigabe.
 * - `flag`:  Aktion wird ausgeführt, aber als Risiko markiert.
 *
 * (Eine Regel sagt nie „allow" — das Nicht-Auslösen einer Regel IST das
 * Erlauben; siehe {@link DecisionAction}.)
 */
export const POLICY_ACTIONS = ['block', 'ask', 'flag'] as const;

/** Eine gültige Regel-Aktion. */
export type PolicyAction = (typeof POLICY_ACTIONS)[number];

/**
 * Aktionen einer Gesamt-Entscheidung der Engine. Zusätzlich zu den
 * Regel-Aktionen gibt es `allow` (keine Regel ausgelöst).
 */
export const DECISION_ACTIONS = ['allow', 'block', 'ask', 'flag'] as const;

/** Eine gültige Entscheidungs-Aktion. */
export type DecisionAction = (typeof DECISION_ACTIONS)[number];

/**
 * Schweregrad-Rangfolge der Aktionen. Bei mehreren ausgelösten Regeln gewinnt
 * die strengste Aktion (block schlägt ask schlägt flag).
 */
export const ACTION_SEVERITY: Record<DecisionAction, number> = {
  allow: 0,
  flag: 1,
  ask: 2,
  block: 3,
};

/**
 * Risikostufen (`risk.level`). Werte identisch zum Event-Schema 0.1.0 aus
 * `@auditwall/audit-store` (`RISK_LEVELS`), hier strukturell wiederholt, um
 * eine Paket-Abhängigkeit zu vermeiden.
 */
export const RISK_LEVELS = ['none', 'low', 'medium', 'high', 'critical'] as const;

/** Eine gültige Risikostufe. */
export type RiskLevel = (typeof RISK_LEVELS)[number];

/** Risiko-Bewertung eines Ereignisses (kompatibel zu `risk` im Event-Schema). */
export interface Risk {
  /** Punktwert 0–10. */
  score: number;
  /** Abgeleitete Risikostufe. */
  level: RiskLevel;
  /** Menschen-/maschinenlesbare Signale (nie ein Rohwert eines Secrets). */
  signals: string[];
}

/**
 * Fachliche Kategorien der Standardregeln (deutsch benannt, weil sie in der
 * Begründung und in `docs/POLICY.md` erscheinen).
 */
export const RULE_CATEGORIES = [
  'destruktiv',
  'vcs',
  'netzwerk',
  'geheimnis-pfad',
  'geheimnis-output',
  'workspace',
  'datenbank',
  'produktion',
  'sensibler-code',
  'ausgabe',
  'mcp',
  'umgehung',
  'aufzeichnung',
] as const;

/** Eine gültige Regel-Kategorie. */
export type RuleCategory = (typeof RULE_CATEGORIES)[number];

/**
 * Schweregrad eines Secret-Funds. Werte identisch zu `SecretSeverity` aus
 * `@auditwall/redactor` (strukturell wiederholt, keine Paket-Abhängigkeit).
 */
export type SecretSeverity = 'low' | 'medium' | 'high' | 'critical';

/** Ein einzelner Treffer des injizierten Secret-Detektors. */
export interface SecretHit {
  /** Muster-ID des Treffers (z. B. `aws-access-key-id`). Nie der Rohwert. */
  pattern_id: string;
  /** Schweregrad des Treffers. */
  severity: SecretSeverity;
}

/**
 * Secret-Detektor-Callback. Bekommt einen Text, liefert die Liste der
 * gefundenen Muster (NIE den Rohwert). Wird typischerweise aus
 * `@auditwall/redactor` (`redactText(...).findings`) gebaut und injiziert.
 * Leeres Array ⇒ kein Fund.
 */
export type SecretDetector = (text: string) => readonly SecretHit[];

/**
 * Beschreibung eines MCP-Servers (für die MCP-Remote-Regel).
 * Alle Felder optional, damit unterschiedliche Adapter-Quellen zulässig sind.
 */
export interface McpServerInfo {
  /** Anzeigename des Servers. */
  name?: string;
  /** Transport-Art: `stdio`, `http`, `sse`, `streamable-http`, … */
  transport?: string;
  /** Remote-URL (falls Transport netzwerkbasiert). */
  url?: string;
  /** Startkommando (bei `stdio`-Servern). */
  command?: string;
  /** Argumente des Startkommandos. */
  args?: readonly string[];
  /** Server bietet Shell-/Kommando-Ausführung an. */
  allowsShell?: boolean;
  /** Umfang des Dateisystem-Zugriffs: `none` | `scoped` | `broad` (o. ä.). */
  filesystemAccess?: string;
}

/**
 * Eingabe für {@link evaluate}. Deckt die vom Hook gelieferten Felder ab:
 * Tool-Name, Bash-Kommando, betroffene Pfade, Tool-Output,
 * MCP-Server sowie Workspace-Root und aktuelles Arbeitsverzeichnis.
 */
export interface PolicyInput {
  /** Tool-Name (z. B. `Bash`, `Write`, `Edit`, `mcp__server__tool`). */
  tool_name: string;
  /** Bash-Kommando (nur bei `tool_name === 'Bash'` o. ä. gesetzt). */
  command?: string;
  /**
   * Signalisiert, dass ein sicherheitsrelevantes Eingabefeld (`command` ODER
   * ein Dateipfad) VOR der Auswertung gekürzt wurde (z. B. Eingabegrößen-Cap
   * des Hook-Runners). Der abgeschnittene Rest kann eine gefährliche Aktion
   * verstecken, die die Regeln nicht mehr sehen — die Engine eskaliert dann
   * fail-CLOSED zu `ask`, statt still zu erlauben.
   */
  input_truncated?: boolean;
  /** Vom Tool berührte Dateipfade (Write/Edit/apply_patch/…). */
  file_paths?: readonly string[];
  /** Tool-Ausgabe (PostToolUse): stdout/stderr o. ä. als Text. */
  tool_output?: string;
  /** MCP-Server-Beschreibung (bei MCP-Tool-Registrierung/-Aufruf). */
  mcp_server?: McpServerInfo;
  /** Wurzel des erlaubten Workspace (für den Pfad-Guard). */
  workspace_root: string;
  /** Aktuelles Arbeitsverzeichnis (für die Auflösung relativer Pfade). */
  cwd: string;
  /**
   * Ablageordner der Audit-Akten, auch in der Schreibweise ohne Symlinks. Ohne
   * Angabe greifen die Regeln zum Schutz der Akten nicht.
   */
  audit_roots?: readonly string[];
  /**
   * Optionaler injizierter Secret-Detektor (Redactor-Muster). Alternativ über
   * {@link EvaluateOptions.secretDetector}. Fehlt beides, greift der eingebaute
   * Minimal-Detektor.
   */
  secret_detector?: SecretDetector;
}
