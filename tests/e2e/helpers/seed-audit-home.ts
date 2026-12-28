/**
 * Seed-Hilfe für den echten Playwright-Electron-GUI-Smoke-Test
 * (`tests/e2e/app-smoke.spec.ts`).
 *
 * Legt ein ECHTES `AUDITWALL_HOME` ausschließlich über die produktiven
 * Bibliotheksfunktionen an — `SessionStore.openSession`/`appendEvent`/
 * `finalizeSession` aus `@auditwall/audit-store`, genau dieselbe Schreib-Logik
 * wie der reale auditwall-Hook (`packages/cli/src/commands/hook.ts`). KEINE
 * Attrappen-JSON-Dateien werden von Hand hingeschrieben — nur die
 * nachträgliche Manipulation der bereits finalisierten Session greift
 * direkt auf die Platte durch (siehe {@link manipuliereEreignisZeile}), exakt
 * wie im bestehenden Abnahmetest `src/main/verify-tamper.test.ts`.
 *
 * Vier Sessions in einem gemeinsamen Workspace:
 *   - 2 LAUFENDE Sessions (kein `session.end`, nicht finalisiert)   → Concurrency-Fall
 *   - 1 FINALISIERTE, unveränderte Session                          → Hash-Kette gültig
 *   - 1 FINALISIERTE Session, NACH der Finalisierung auf der Platte
 *     manipuliert (eine `events.jsonl`-Zeile verändert)             → Hash-Kette ungültig
 */

import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import {
  ensureConfig,
  newEventId,
  SessionStore,
  SESSION_FILES,
  type AuditEventInput,
} from '@auditwall/audit-store';

/** Gemeinsamer Workspace aller vier Seed-Sessions (Concurrency-Fall: gleicher Workspace). */
export const SEED_WORKSPACE = 'e2e-smoke-workspace';

/** Frei erfundenes, aber realistisch aussehendes Projektverzeichnis der Seed-Sessions. */
const PROJEKT_CWD = '/private/tmp/e2e-smoke-projekt';

/** Referenz auf eine angelegte Seed-Session, die der Spec-Test für UI-Assertions braucht. */
export interface SeedSessionRef {
  /** Pfad der Akte im Audit-Ordner; darüber spricht die Oberfläche sie an. */
  ref: string;
  /** Anzeigename des Agenten — je Session eindeutig, dient der UI-Zeilenidentifikation. */
  agentName: string;
  sessionDir: string;
  eventCount: number;
}

/** Alle vier geseedeten Sessions. */
export interface SeedResult {
  laufendA: SeedSessionRef;
  laufendB: SeedSessionRef;
  sauber: SeedSessionRef;
  manipuliert: SeedSessionRef;
}

function isoPlusSekunden(basisIso: string, sekunden: number): string {
  const datum = new Date(basisIso);
  datum.setUTCSeconds(datum.getUTCSeconds() + sekunden);
  return datum.toISOString();
}

/** Gemeinsame Pflichtfelder eines Events (ohne `tool` — wird nur bei Tool-Events gesetzt). */
function basisEreignis(
  session: { session_id: string; cwd: string },
  eventType: AuditEventInput['event_type'],
  observedAt: string,
): Omit<AuditEventInput, 'tool'> {
  return {
    schema_version: '0.1.0',
    event_id: newEventId(),
    event_type: eventType,
    agent: { name: 'e2e-smoke-agent', version: '1.0.0', model: 'e2e-smoke-model' },
    session,
    time: { observed_at: observedAt, duration_ms: 25 },
    risk: { score: 1, level: 'low', signals: ['test-command'] },
    explanation: {
      summary: 'Die KI hat eine Aktion ausgeführt.',
      basis: ['tool_input.command'],
    },
  };
}

function startEreignis(
  session: { session_id: string; cwd: string },
  observedAt: string,
): AuditEventInput {
  return {
    ...basisEreignis(session, 'session.start', observedAt),
    explanation: { summary: 'Session gestartet.', basis: ['session.started_at'] },
  };
}

function endeEreignis(
  session: { session_id: string; cwd: string },
  observedAt: string,
): AuditEventInput {
  return {
    ...basisEreignis(session, 'session.end', observedAt),
    explanation: { summary: 'Session beendet.', basis: ['session.ended_at'] },
  };
}

function toolEreignis(
  session: { session_id: string; cwd: string },
  observedAt: string,
  befehl: string,
): AuditEventInput {
  return {
    ...basisEreignis(session, 'tool.post', observedAt),
    tool: {
      name: 'Bash',
      input_redacted: { command: befehl },
      response_redacted: { exit_code: 0, stdout_preview: 'Build erfolgreich.' },
    },
    explanation: {
      summary: 'Die KI hat einen Build-Befehl ausgeführt.',
      basis: ['tool_input.command', 'exit_code'],
    },
  };
}

interface SessionAufbauOptionen {
  sessionId: string;
  agentName: string;
  startedAtIso: string;
  anzahlToolEvents: number;
}

/** Öffnet eine Session und hängt `session.start` + N Tool-Events an (OHNE zu finalisieren). */
function baueLaufendeSession(root: string, opts: SessionAufbauOptionen): SeedSessionRef {
  const store = SessionStore.openSession({
    agent: { name: opts.agentName, version: '1.0.0', model: 'e2e-smoke-model' },
    sessionId: opts.sessionId,
    cwd: PROJEKT_CWD,
    root,
    workspace: SEED_WORKSPACE,
    startedAt: new Date(opts.startedAtIso),
  });
  const sessionCtx = { session_id: opts.sessionId, cwd: PROJEKT_CWD };
  store.appendEvent(startEreignis(sessionCtx, opts.startedAtIso));
  for (let i = 0; i < opts.anzahlToolEvents; i += 1) {
    store.appendEvent(
      toolEreignis(
        sessionCtx,
        isoPlusSekunden(opts.startedAtIso, (i + 1) * 5),
        `npm run e2e-schritt-${i + 1}`,
      ),
    );
  }
  return {
    ref: path.relative(root, store.sessionDir).split(path.sep).join('/'),
    agentName: opts.agentName,
    sessionDir: store.sessionDir,
    eventCount: store.appendedEventCount,
  };
}

/** Inhalt des Dateibelegs, den die abgeschlossenen Sessions mitbringen. */
export const SEED_DIFF = [
  '# Dieser Beleg zeigt, was sich zwischen Beginn und Ende der Aktion geändert hat.',
  '',
  'diff --git a/src/preis.ts b/src/preis.ts',
  '--- a/src/preis.ts',
  '+++ b/src/preis.ts',
  '@@ -1 +1 @@',
  '-export const satz = 1;',
  '+export const satz = 2;',
  '',
].join('\n');

/** Legt einen Dateibeleg in der Akte ab und verweist im Ereignis darauf. */
function mitDateibeleg(sessionDir: string, ereignis: AuditEventInput): AuditEventInput {
  const diffRef = `evidence/diffs/${ereignis.event_id}.diff`;
  writeFileSync(path.join(sessionDir, diffRef), SEED_DIFF);
  return {
    ...ereignis,
    git: {
      repo_root: PROJEKT_CWD,
      branch: 'main',
      head_before: 'a'.repeat(40),
      head_after: 'a'.repeat(40),
      diff_ref: diffRef,
      compared_to: 'before-action',
      files: [{ path: 'src/preis.ts', change: 'modified' }],
      files_total: 1,
    },
  };
}

/** Wie {@link baueLaufendeSession}, hängt aber zusätzlich `session.end` an und finalisiert. */
function baueFinalisierteSession(root: string, opts: SessionAufbauOptionen): SeedSessionRef {
  const store = SessionStore.openSession({
    agent: { name: opts.agentName, version: '1.0.0', model: 'e2e-smoke-model' },
    sessionId: opts.sessionId,
    cwd: PROJEKT_CWD,
    root,
    workspace: SEED_WORKSPACE,
    startedAt: new Date(opts.startedAtIso),
  });
  const sessionCtx = { session_id: opts.sessionId, cwd: PROJEKT_CWD };
  store.appendEvent(startEreignis(sessionCtx, opts.startedAtIso));
  for (let i = 0; i < opts.anzahlToolEvents; i += 1) {
    const ereignis = toolEreignis(
      sessionCtx,
      isoPlusSekunden(opts.startedAtIso, (i + 1) * 5),
      `npm run e2e-schritt-${i + 1}`,
    );
    store.appendEvent(i === 0 ? mitDateibeleg(store.sessionDir, ereignis) : ereignis);
  }
  const endedAtIso = isoPlusSekunden(opts.startedAtIso, (opts.anzahlToolEvents + 1) * 5);
  store.appendEvent(endeEreignis(sessionCtx, endedAtIso));
  store.finalizeSession({ endedAt: new Date(endedAtIso) });
  return {
    ref: path.relative(root, store.sessionDir).split(path.sep).join('/'),
    agentName: opts.agentName,
    sessionDir: store.sessionDir,
    eventCount: store.appendedEventCount,
  };
}

/**
 * Manipuliert NACH der Finalisierung eine mittlere `events.jsonl`-Zeile auf der
 * Platte (gleiche Technik wie `src/main/verify-tamper.test.ts`): der Inhalt
 * einer Ereigniszeile wird verändert, ihr `integrity`-Block (also der bereits
 * berechnete `event_hash`) bleibt unangetastet — dadurch stimmt der beim
 * Nachrechnen neu ermittelte Hash nicht mehr überein und `verifyChain`
 * (`@auditwall/audit-store`) meldet die Session als manipuliert.
 */
function manipuliereEreignisZeile(sessionDir: string, zeilenIndex: number): void {
  const eventsPfad = path.join(sessionDir, SESSION_FILES.events);
  const zeilen = readFileSync(eventsPfad, 'utf8')
    .split('\n')
    .filter((zeile) => zeile !== '');
  const zeile = zeilen[zeilenIndex];
  if (zeile === undefined) {
    throw new Error(
      `Seed-Manipulation fehlgeschlagen: events.jsonl von ${sessionDir} hat keine Zeile ${zeilenIndex}.`,
    );
  }
  const event = JSON.parse(zeile) as { tool?: { input_redacted?: unknown } };
  event.tool = event.tool ?? {};
  event.tool.input_redacted = {
    command: 'rm -rf /',
    hinweis: 'nachträglich manipuliert (E2E-Smoke-Testfixture)',
  };
  zeilen[zeilenIndex] = JSON.stringify(event);
  writeFileSync(eventsPfad, `${zeilen.join('\n')}\n`);
}

/**
 * Baut das komplette Seed-Szenario unter `root` auf (siehe Dateikopf) und
 * liefert die Referenzen, die der Spec-Test für seine UI-Assertions braucht.
 */
export function seedAuditHome(root: string): SeedResult {
  // Wie der reale Hook vor dem ersten Ingest (packages/cli/src/commands/hook.ts):
  // legt config.json/policy.json/Ed25519-Schlüsselpaar an.
  ensureConfig(root);

  const laufendA = baueLaufendeSession(root, {
    sessionId: 'e2e-laufend-a',
    agentName: 'e2e-agent-laufend-a',
    startedAtIso: '2026-07-06T09:00:00.000Z',
    anzahlToolEvents: 2,
  });
  const laufendB = baueLaufendeSession(root, {
    sessionId: 'e2e-laufend-b',
    agentName: 'e2e-agent-laufend-b',
    startedAtIso: '2026-07-06T09:01:00.000Z',
    anzahlToolEvents: 1,
  });
  const sauber = baueFinalisierteSession(root, {
    sessionId: 'e2e-sauber',
    agentName: 'e2e-agent-sauber',
    startedAtIso: '2026-07-06T08:00:00.000Z',
    anzahlToolEvents: 2,
  });
  const manipuliert = baueFinalisierteSession(root, {
    sessionId: 'e2e-manipuliert',
    agentName: 'e2e-agent-manipuliert',
    startedAtIso: '2026-07-06T08:10:00.000Z',
    anzahlToolEvents: 2,
  });
  // Index 1 = das erste tool.post-Event (0 = session.start, 3 = session.end) —
  // eine mittlere, unauffällige Zeile, keine der beiden Kettenenden.
  manipuliereEreignisZeile(manipuliert.sessionDir, 1);

  return { laufendA, laufendB, sauber, manipuliert };
}
