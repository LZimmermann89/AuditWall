/**
 * Zod-Request-Schemas für die IPC-Vertrauensgrenze.
 *
 * JEDER IPC-Kanal validiert seine Eingabe mit dem hier definierten Schema,
 * BEVOR der Main-Prozess irgendetwas liest (IPC ist eine
 * Vertrauensgrenze). Die Schemas sind restriktiv (`.strict()`,
 * Längenbegrenzungen), damit ein kompromittierter Renderer die Handler nicht
 * mit unerwarteten Strukturen oder überlangen Werten füttern kann.
 *
 * Single Source of Truth: Die zugehörigen Antworttypen liegen in `types.ts`,
 * die Kanalnamen in `channels.ts`.
 */

import { z } from 'zod';

import { policyConfigSchema } from '@auditwall/policy-engine';

import {
  AGENT_IPC,
  IPC,
  SETUP_IPC,
  type AgentIpcChannel,
  type IpcChannel,
  type SetupIpcChannel,
} from './channels.js';

/** Verbietet Steuerzeichen (inkl. Nullbyte) — linear, kein ReDoS. */
function ohneSteuerzeichen(wert: string): boolean {
  for (let i = 0; i < wert.length; i += 1) {
    const code = wert.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return false;
    }
  }
  return true;
}

/** Eine Session-Referenz (Session-ID oder Ordnername) — begrenzte Länge, keine Steuerzeichen. */
export const refRequestSchema = z
  .object({
    ref: z
      .string()
      .min(1, 'ref darf nicht leer sein')
      .max(512, 'ref ist zu lang')
      .refine(ohneSteuerzeichen, 'ref enthält unzulässige Steuerzeichen'),
  })
  .strict();

/** Optionaler Workspace-Filter (null = alle Workspaces). */
export const workspaceRequestSchema = z
  .object({
    workspace: z
      .string()
      .max(256, 'workspace ist zu lang')
      .refine(ohneSteuerzeichen, 'workspace enthält unzulässige Steuerzeichen')
      .nullable(),
  })
  .strict();

/** Leere Eingabe (Kanäle ohne Parameter). */
export const emptyRequestSchema = z.object({}).strict();

/**
 * Diff-Referenz: Session-Referenz + Diff-Dateiname. Der Diff-Name ist
 * restriktiv (nur `[A-Za-z0-9._-]`, keine Separatoren/`..`), sodass
 * schon an der Vertrauensgrenze KEIN Pfad-Traversal möglich ist (fail-closed);
 * der Main-Prozess prüft zusätzlich contained.
 */
export const diffRequestSchema = z
  .object({
    ref: z
      .string()
      .min(1, 'ref darf nicht leer sein')
      .max(512, 'ref ist zu lang')
      .refine(ohneSteuerzeichen, 'ref enthält unzulässige Steuerzeichen'),
    diffId: z
      .string()
      .min(1, 'diffId darf nicht leer sein')
      .max(256, 'diffId ist zu lang')
      .regex(/^[A-Za-z0-9._-]+$/, 'diffId enthält unzulässige Zeichen'),
  })
  .strict();

/**
 * Policy-Speichern: der gewünschte policy.json-Inhalt, validiert mit dem
 * kanonischen Schema aus @auditwall/policy-engine (Single Source of Truth).
 * Fail-closed: jede ungültige Struktur (falsche Aktion, kaputte Regel) wird an
 * der Vertrauensgrenze abgelehnt, BEVOR irgendetwas geschrieben wird.
 */
export const savePolicyRequestSchema = z
  .object({
    config: policyConfigSchema,
  })
  .strict();

/**
 * Export-Anfrage (diskriminiert über `kind`). Der Rohdaten-Export
 * (`audit-pack` mit `includeRaw`) trägt ein separates `confirmRaw`-Flag; die
 * eigentliche Bestätigungspflicht setzt der Dispatcher fail-closed durch.
 */
export const exportRequestSchema = z.discriminatedUnion('kind', [
  z
    .object({
      kind: z.literal('audit-pack'),
      ref: z
        .string()
        .min(1)
        .max(512)
        .refine(ohneSteuerzeichen, 'ref enthält unzulässige Steuerzeichen'),
      includeRaw: z.boolean(),
      confirmRaw: z.boolean(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('management-report'),
      ref: z
        .string()
        .min(1)
        .max(512)
        .refine(ohneSteuerzeichen, 'ref enthält unzulässige Steuerzeichen'),
    })
    .strict(),
  z
    .object({
      kind: z.literal('readiness'),
      workspace: z
        .string()
        .max(256)
        .refine(ohneSteuerzeichen, 'workspace enthält unzulässige Steuerzeichen')
        .nullable(),
    })
    .strict(),
]);

/**
 * PRIVILEGIERTE Setup-IPC — enge, `.strict()`-Schemas.
 *
 * Kern der Absicherung: Der Renderer darf AUSSCHLIESSLICH
 * `adapter ∈ {claude,codex}`, `scope ∈ {user,project}` und `enabled: bool`
 * (bzw. `mode ∈ {1,2,3}`) liefern — KEINEN Pfad, KEIN Kommando, KEINE weiteren
 * Felder. `.strict()` lehnt jedes Zusatzfeld (z. B. ein untergeschobenes
 * `settingsPath`/`command`) an der Vertrauensgrenze fail-closed ab; der Ziel-Pfad
 * und das Hook-Kommando werden ausschließlich im Main-Prozess fest berechnet
 * (siehe `setup-service.ts`).
 */
export const setAdapterRequestSchema = z
  .object({
    adapter: z.enum(['claude', 'codex']),
    scope: z.enum(['user', 'project']),
    enabled: z.boolean(),
  })
  .strict();

/** Redaktionsmodus setzen: nur 1, 2 oder 3 (Modus 3 wird nicht über den Wizard aktiviert). */
export const setRedactionModeRequestSchema = z
  .object({
    mode: z.union([z.literal(1), z.literal(2), z.literal(3)]),
  })
  .strict();

export type SetAdapterRequest = z.infer<typeof setAdapterRequestSchema>;
export type SetRedactionModeRequest = z.infer<typeof setRedactionModeRequestSchema>;

/**
 * Zuordnung Setup-Kanal → Request-Schema (getrennt von {@link REQUEST_SCHEMAS}).
 * Ein Setup-Kanal ohne Eintrag existiert nicht (fail-closed). Der Setup-Dispatcher
 * validiert hierüber, BEVOR der Main-Prozess irgendetwas installiert/schreibt.
 */
export const SETUP_REQUEST_SCHEMAS: Record<SetupIpcChannel, z.ZodTypeAny> = {
  [SETUP_IPC.getSetupStatus]: emptyRequestSchema,
  [SETUP_IPC.setAdapterEnabled]: setAdapterRequestSchema,
  [SETUP_IPC.runSelftest]: emptyRequestSchema,
  [SETUP_IPC.setRedactionMode]: setRedactionModeRequestSchema,
};

/**
 * PRIVILEGIERTE Agent-IPC (OS-Prozess-Erkennung + Projekt-Aufzeichnung +
 * Log-Ordner) — enge, `.strict()`-Schemas.
 *
 * `setProjectRecording` nimmt einen `projectPath` an; die eigentliche
 * Sicherheitskontrolle ist die Allowlist-Prüfung im Main (agent-service.ts) —
 * ein nicht-allowlisteter Pfad wird fail-closed abgelehnt (kein Schreiben).
 * `openSessionLogFolder` nimmt eine `sessionRef` an, die der Main contained gegen
 * die Audit-Wurzel auflöst (nie ein beliebiger Renderer-Pfad).
 */
export const setProjectRecordingRequestSchema = z
  .object({
    projectPath: z
      .string()
      .min(1, 'projectPath darf nicht leer sein')
      .max(4096, 'projectPath ist zu lang')
      .refine(ohneSteuerzeichen, 'projectPath enthält unzulässige Steuerzeichen'),
    enabled: z.boolean(),
  })
  .strict();

export const openSessionLogFolderRequestSchema = z
  .object({
    sessionRef: z
      .string()
      .min(1, 'sessionRef darf nicht leer sein')
      .max(512, 'sessionRef ist zu lang')
      .refine(ohneSteuerzeichen, 'sessionRef enthält unzulässige Steuerzeichen'),
  })
  .strict();

export const setAutoOpenLogFolderRequestSchema = z
  .object({
    enabled: z.boolean(),
  })
  .strict();

export type SetProjectRecordingRequest = z.infer<typeof setProjectRecordingRequestSchema>;
export type OpenSessionLogFolderRequest = z.infer<typeof openSessionLogFolderRequestSchema>;
export type SetAutoOpenLogFolderRequest = z.infer<typeof setAutoOpenLogFolderRequestSchema>;

/**
 * Zuordnung Agent-Kanal → Request-Schema (getrennt von {@link REQUEST_SCHEMAS}
 * und {@link SETUP_REQUEST_SCHEMAS}). Ein Agent-Kanal ohne Eintrag existiert
 * nicht (fail-closed). Der Agent-Dispatcher validiert hierüber, BEVOR der
 * Main-Prozess Prozesse liest, in eine settings.json schreibt oder einen Ordner
 * öffnet.
 */
export const AGENT_REQUEST_SCHEMAS: Record<AgentIpcChannel, z.ZodTypeAny> = {
  [AGENT_IPC.getRunningAgentSessions]: emptyRequestSchema,
  [AGENT_IPC.getRecordableProjects]: emptyRequestSchema,
  [AGENT_IPC.setProjectRecording]: setProjectRecordingRequestSchema,
  [AGENT_IPC.openSessionLogFolder]: openSessionLogFolderRequestSchema,
  [AGENT_IPC.getAppSettings]: emptyRequestSchema,
  [AGENT_IPC.setAutoOpenLogFolder]: setAutoOpenLogFolderRequestSchema,
};

export type RefRequest = z.infer<typeof refRequestSchema>;
export type WorkspaceRequest = z.infer<typeof workspaceRequestSchema>;
export type EmptyRequest = z.infer<typeof emptyRequestSchema>;
export type DiffRequest = z.infer<typeof diffRequestSchema>;
export type SavePolicyRequest = z.infer<typeof savePolicyRequestSchema>;
export type ExportRequest = z.infer<typeof exportRequestSchema>;

/**
 * Zuordnung Kanal → Request-Schema. Der Main-Dispatcher wählt hierüber das
 * passende Schema; ein Kanal ohne Eintrag existiert nicht (fail-closed).
 */
export const REQUEST_SCHEMAS: Record<IpcChannel, z.ZodTypeAny> = {
  [IPC.listSessions]: workspaceRequestSchema,
  [IPC.getSession]: refRequestSchema,
  [IPC.getEvents]: refRequestSchema,
  [IPC.verifySession]: refRequestSchema,
  [IPC.getBelegInfo]: emptyRequestSchema,
  [IPC.getWorkspaces]: emptyRequestSchema,
  [IPC.getPolicy]: emptyRequestSchema,
  [IPC.getReadiness]: workspaceRequestSchema,
  [IPC.getSelftestInfo]: emptyRequestSchema,
  [IPC.getDiffIndex]: refRequestSchema,
  [IPC.getDiff]: diffRequestSchema,
  [IPC.runSelftest]: emptyRequestSchema,
  [IPC.savePolicy]: savePolicyRequestSchema,
  [IPC.runExport]: exportRequestSchema,
};
