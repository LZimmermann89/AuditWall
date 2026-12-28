/**
 * `auditwall import-aider <analytics.jsonl> [--workspace <name>]`
 *
 * Liest Aiders Analytics-JSONL (aus `--analytics-log`, siehe »auditwall install
 * aider«) und speist jede Zeile über den Aider-Adapter in DIESELBE geteilte
 * Ingest-Pipeline ein wie »auditwall ingest«/»auditwall hook« — Redaktion,
 * Hash-Kette, Erklärung und session.md werden vollständig wiederverwendet.
 *
 * WARUM EIN EIGENES KOMMANDO (nicht »hook --aider«): Aider hat KEINEN Command-Hook.
 * Es gibt kein stdin-JSON pro Event, das ein Hook-Runner verarbeiten könnte. Die
 * einzige belegte strukturierte Echtzeitquelle ist die Analytics-JSONL — eine
 * append-only Datei. »import-aider« ist der Name dafür: ein nachgelagerter
 * BATCH-Import einer Datei, kein synchroner Hook. Der Name folgt NICHT dem
 * »hook«-Muster, um keine Hook-Fähigkeit vorzutäuschen, die Aider nicht hat.
 *
 * SESSION-GRUPPIERUNG: Aider-Analytics enthält KEINE Session-ID. Der
 * Import vergibt sie deterministisch aus der Ereignisreihenfolge:
 *   - Aiders `cli session` beginnt eine Session (→ frische Session-ID, session.start),
 *   - Folge-Events (`message_send` → assistant.message) hängen an dieser Session,
 *   - `exit` (→ session.end) finalisiert die Session (Kettenabschluss),
 *   - Events VOR dem ersten `cli session` (angerissenes Log) erhalten eine eigene
 *     synthetische Session, statt fälschlich an eine fremde offene Session zu geraten.
 * Nicht abgebildete/inhaltslose Analytics-Events werden übersprungen.
 *
 * GRENZE: Die Analytics-`properties` tragen NUR Metadaten (Modell, Token,
 * Kosten, edit_format, Flags, exit-Grund) — KEINEN Prompt-Text, KEINE LLM-Antwort,
 * KEINEN Shell-Command, KEIN Diff. Der Erfassungsgrad ist damit deutlich niedriger
 * als bei Claude/Codex/Gemini (docs/ADAPTER-AIDER.md).
 *
 * Alles vollständig lokal: kein Netzwerk, kein Port, keine Telemetrie.
 */

import { existsSync, readFileSync, statSync } from 'node:fs';

import {
  AIDER_EVENT_TO_TYPE,
  normalizeAiderEvent,
  parseAiderJsonl,
} from '@auditwall/aider-adapter';
import { ensureConfig, resolveAuditRoot, ulid, type SessionStore } from '@auditwall/audit-store';

import type { ParsedArgs } from '../args.js';
import { CliError, type CliContext } from '../context.js';
import { PASSPHRASE_ENV, ingestRawEvent, sanitizeWorkspace } from '../ingest-core.js';
import { cliMeta } from '../meta.js';
import { parseRawIngestEvent } from '../raw-event.js';

/** Aider-Analytics-Events, die eine (neue) Session eröffnen. */
function isSessionStartEvent(eventName: string): boolean {
  return (
    Object.prototype.hasOwnProperty.call(AIDER_EVENT_TO_TYPE, eventName) &&
    AIDER_EVENT_TO_TYPE[eventName as keyof typeof AIDER_EVENT_TO_TYPE] === 'session.start'
  );
}

/** Aider-Analytics-Events, die eine Session abschließen. */
function isSessionEndEvent(eventName: string): boolean {
  return (
    Object.prototype.hasOwnProperty.call(AIDER_EVENT_TO_TYPE, eventName) &&
    AIDER_EVENT_TO_TYPE[eventName as keyof typeof AIDER_EVENT_TO_TYPE] === 'session.end'
  );
}

/** Führt `auditwall import-aider` aus. Liefert den Exit-Code. */
export async function runImportAider(ctx: CliContext, args: ParsedArgs): Promise<number> {
  const datei = args.positionals[0];
  if (datei === undefined || datei.trim() === '') {
    throw new CliError(
      'Bitte den Pfad zu Aiders Analytics-JSONL angeben, z. B.: ' +
        'auditwall import-aider ~/.auditwall/aider-analytics.jsonl',
    );
  }
  if (!existsSync(datei) || !statSync(datei).isFile()) {
    throw new CliError(
      `Die Analytics-JSONL »${datei}« wurde nicht gefunden (oder ist keine Datei). Pfad prüfen ` +
        'und ggf. »auditwall install aider« ausführen, damit Aider die Datei anlegt.',
    );
  }

  let text: string;
  try {
    text = readFileSync(datei, 'utf8');
  } catch (fehler) {
    throw new CliError(`Die Datei »${datei}« konnte nicht gelesen werden: ${String(fehler)}`);
  }

  const { events, skipped } = parseAiderJsonl(text);

  const root = resolveAuditRoot(ctx.env);
  const config = ensureConfig(root);
  const workspace = sanitizeWorkspace(args.options['workspace'] ?? config.workspace_default);

  let currentSessionId: string | undefined;
  let openedSessions = 0;
  let ingestedCount = 0;
  let finalizedCount = 0;
  const ignored: string[] = [];
  const akten = new Map<string, SessionStore>();
  const perType = new Map<string, number>();

  for (const ev of events) {
    // Session-ID aus der Reihenfolge ableiten (Analytics trägt keine).
    if (isSessionStartEvent(ev.eventName)) {
      currentSessionId = ulid();
    } else if (currentSessionId === undefined) {
      // Event vor dem ersten `cli session` → eigene synthetische Session.
      currentSessionId = ulid();
    }

    const normalized = normalizeAiderEvent(ev.data, { sessionId: currentSessionId });
    if (normalized.kind === 'ignored') {
      ignored.push(ev.eventName);
      continue;
    }

    const raw = parseRawIngestEvent(normalized.event);
    const ergebnis = ingestRawEvent(raw, {
      root,
      workspace,
      requestedSessionId: raw.session_id,
      configMode: config.redaction_mode,
      toolVersion: cliMeta().version,
      cwd: ctx.cwd,
      passphrase: ctx.env[PASSPHRASE_ENV],
      env: ctx.env,
    });

    ingestedCount += 1;
    perType.set(raw.event_type, (perType.get(raw.event_type) ?? 0) + 1);
    if (ergebnis.openedNew) {
      openedSessions += 1;
    }
    akten.set(ergebnis.sessionDir, ergebnis.store);
    if (ergebnis.finalized) {
      finalizedCount += 1;
      // Session ist finalisiert — die nächste Zeile beginnt ggf. eine neue.
      currentSessionId = undefined;
    }

    // Defensive: `exit` sollte finalisiert haben; falls die Pipeline aus anderem
    // Grund nicht finalisierte, dennoch die Gruppierung zurücksetzen.
    if (isSessionEndEvent(ev.eventName)) {
      currentSessionId = undefined;
    }
  }

  // Fehlt im Log das Ende einer Sitzung, bleibt ihre Akte offen und braucht noch die Timeline.
  for (const store of akten.values()) store.updateSessionMdSnapshot();

  ctx.out('AuditWall: Aider-Analytics importieren');
  ctx.out('');
  ctx.out(`Quelldatei:        ${datei}`);
  ctx.out(`Workspace:         ${workspace}`);
  ctx.out(`Gelesene Events:   ${events.length}`);
  ctx.out(`Aufgenommen:       ${ingestedCount}`);
  if (perType.size > 0) {
    const verteilung = [...perType.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([typ, anzahl]) => `${typ}=${anzahl}`)
      .join(', ');
    ctx.out(`  davon:           ${verteilung}`);
  }
  ctx.out(`Neue Sessions:     ${openedSessions}`);
  ctx.out(`Finalisiert:       ${finalizedCount}`);
  if (ignored.length > 0) {
    ctx.out(
      `Übersprungen (nicht abgebildet/inhaltslos): ${ignored.length} ` +
        `(${[...new Set(ignored)].sort().join(', ')})`,
    );
  }
  if (skipped.length > 0) {
    ctx.out(
      `Kaputte/angerissene Zeilen übersprungen: ${skipped.length} ` +
        `(erste: Zeile ${skipped[0]?.line}).`,
    );
  }
  ctx.out('');
  ctx.out(
    'Grenze: Aiders Analytics liefert nur Metadaten (Modell/Token/Kosten/' +
      'edit_format/Flags/exit-Grund). Prompt-Text, LLM-Antwort, ' +
      'Shell-Command und Diff fehlen. Prüfen mit »auditwall verify <session>«.',
  );
  return 0;
}
