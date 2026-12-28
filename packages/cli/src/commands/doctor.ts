/**
 * `auditwall doctor`
 *
 * Diagnose als erste Support-Instanz (alles lokal, keine Datenübertragung):
 *   - Node-Version (erforderlich: >= 24)
 *   - Audit-Root vorhanden und beschreibbar (AUDITWALL_HOME bzw. ~/AuditWall)
 *   - config.json vorhanden und valide (wird bei Bedarf mit Defaults angelegt)
 *   - policy.json lesbar, jede eigene Regel wirksam
 *   - Ed25519-Schlüsselpaar vorhanden, private-key.pem mit Dateirechten 0600
 *   - Public-Key-Fingerprint (SHA-256 über den SPKI-DER-Export, formatiert)
 *   - Hooks von Claude Code, Codex und Gemini CLI: eingetragen, und können sie laufen?
 *   - Version der CLI
 *
 * Exit-Codes: 0 = alle Prüfungen bestanden, 1 = mindestens ein Problem.
 */

import { rmSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import {
  configDir,
  ensureConfig,
  ensureKeyPair,
  loadPublicKey,
  missingHookFiles,
  offeneAblageordner,
  ordnerAnlegen,
  publicKeyFingerprint,
  resolveAuditRoot,
} from '@auditwall/audit-store';
import { loadPolicyConfig, resolvePolicy } from '@auditwall/policy-engine';

import type { CliContext } from '../context.js';
import { cliMeta } from '../meta.js';
import { HOOK_AGENTEN, inspectHooks, startHindernis, type HookAgentCli } from './install.js';
import {
  claudeRecordingStatus,
  claudeSettingsFiles,
  fehlendeEreignisse,
} from '../recording-status.js';

const REDAKTIONSMODUS_LABELS: Record<number, string> = {
  1: '1 (Minimal: nur Metadaten)',
  2: '2 (Standard: Inhalte redigiert)',
  3: '3 (Vollbeleg: Rohdaten lokal verschlüsselt)',
};

/**
 * SHA-256-Fingerprint eines Public Keys über den SPKI-DER-Export, formatiert
 * als Hex-Paare mit Doppelpunkten (out-of-band vergleichbar). Re-Export der
 * gemeinsamen Implementierung aus `@auditwall/audit-store`, damit `doctor` und
 * der Audit-Pack-Export denselben Fingerprint erzeugen.
 */
export { publicKeyFingerprint };

interface DoctorCheckResult {
  ok: boolean;
  zeilen: string[];
}

function pruefeNodeVersion(nodeVersion: string): DoctorCheckResult {
  const major = Number.parseInt(nodeVersion.replace(/^v/, '').split('.')[0] ?? '0', 10);
  const ok = major >= 24;
  return {
    ok,
    zeilen: [
      ok
        ? `[OK]      Node-Version: ${nodeVersion} (erforderlich: >= 24)`
        : `[FEHLER]  Node-Version: ${nodeVersion}, erforderlich ist Node >= 24.`,
    ],
  };
}

function pruefeAuditRoot(root: string, envGesetzt: boolean): DoctorCheckResult {
  const quelle = envGesetzt ? 'aus AUDITWALL_HOME' : 'Standard (~/AuditWall)';
  try {
    ordnerAnlegen(root);
    const probe = path.join(root, '.auditwall-doctor-probe');
    writeFileSync(probe, 'probe', 'utf8');
    rmSync(probe, { force: true });
    return { ok: true, zeilen: [`[OK]      Audit-Root beschreibbar: ${root} (${quelle})`] };
  } catch (fehler) {
    return {
      ok: false,
      zeilen: [
        `[FEHLER]  Audit-Root nicht beschreibbar: ${root} (${quelle}): ` +
          `${fehler instanceof Error ? fehler.message : String(fehler)}`,
      ],
    };
  }
}

function pruefeKonfiguration(root: string): DoctorCheckResult {
  try {
    const config = ensureConfig(root);
    const modus = REDAKTIONSMODUS_LABELS[config.redaction_mode] ?? String(config.redaction_mode);
    return {
      ok: true,
      zeilen: [
        `[OK]      config.json valide: Redaktionsmodus ${modus}, ` +
          `Standard-Workspace »${config.workspace_default}«`,
      ],
    };
  } catch (fehler) {
    return {
      ok: false,
      zeilen: [
        `[FEHLER]  Konfiguration: ${fehler instanceof Error ? fehler.message : String(fehler)}`,
      ],
    };
  }
}

/** Prüft nach dem Laden der Konfiguration, die eine offene Ablage schließt. */
function pruefeAblagerechte(root: string, platform: NodeJS.Platform): DoctorCheckResult {
  if (platform === 'win32') {
    return {
      ok: true,
      zeilen: ['[INFO]    Zugriff auf die Akten: Unter Windows gelten die NTFS-Berechtigungen.'],
    };
  }
  const offen = offeneAblageordner(root);
  if (offen.length === 0) {
    return { ok: true, zeilen: ['[OK]      Zugriff auf die Akten: nur der eigene Benutzer'] };
  }
  return {
    ok: false,
    zeilen: offen.map(
      (ordner) =>
        `[FEHLER]  Andere Benutzer dieses Rechners können ${ordner} öffnen, und die Rechte ` +
        'ließen sich nicht ändern. Beheben mit dem Benutzer, dem der Ordner gehört: ' +
        `chmod 700 "${ordner}"`,
    ),
  };
}

/** Meldet, was der Hook sonst nur nebenbei auf stderr sagt. */
function pruefeRegelwerk(root: string): DoctorCheckResult {
  try {
    const config = loadPolicyConfig(root);
    const { rules, warnings } = resolvePolicy(config);
    const eigene = (config.rules ?? []).length;
    return {
      ok: warnings.length === 0,
      zeilen: [
        `[OK]      Regelwerk: ${rules.length} aktive Regeln, ${eigene} eigene Einstellungen in policy.json`,
        ...warnings.map((w) => `[FEHLER]  ${w}`),
      ],
    };
  } catch (fehler) {
    return {
      ok: false,
      zeilen: [
        `[FEHLER]  ${fehler instanceof Error ? fehler.message : String(fehler)} ` +
          'Bis zur Korrektur gelten nur die Standardregeln.',
      ],
    };
  }
}

function pruefeSchluessel(root: string, platform: NodeJS.Platform): DoctorCheckResult {
  const zeilen: string[] = [];
  let ok = true;
  try {
    const paths = ensureKeyPair(root);
    zeilen.push(
      paths.created
        ? `[OK]      Ed25519-Schlüsselpaar neu erzeugt: ${configDir(root)}`
        : `[OK]      Ed25519-Schlüsselpaar vorhanden: ${configDir(root)}`,
    );

    if (platform === 'win32') {
      zeilen.push(
        '[INFO]    Dateirechte-Prüfung (0600) wird unter Windows übersprungen. Schränk den ' +
          'Zugriff auf private-key.pem über die NTFS-Berechtigungen ein.',
      );
    } else {
      const mode = statSync(paths.privateKeyPath).mode & 0o777;
      if (mode === 0o600) {
        zeilen.push('[OK]      private-key.pem Dateirechte: 0600 (nur Eigentümer)');
      } else {
        ok = false;
        zeilen.push(
          `[FEHLER]  private-key.pem hat Dateirechte 0${mode.toString(8)} statt 0600. ` +
            `Beheben mit: chmod 600 ${paths.privateKeyPath}`,
        );
      }
    }

    const fingerprint = publicKeyFingerprint(loadPublicKey(root));
    zeilen.push(`          Public-Key-Fingerprint: ${fingerprint}`);
    zeilen.push('          (Zum Abgleich signierter Audit-Packs über einen zweiten Kanal.)');
  } catch (fehler) {
    ok = false;
    zeilen.push(
      `[FEHLER]  Schlüsselpaar: ${fehler instanceof Error ? fehler.message : String(fehler)}`,
    );
  }
  return { ok, zeilen };
}

/** Eine eingetragene Aufzeichnung, die durch eine andere Datei abgeschaltet oder unvollständig ist. */
function pruefeClaudeAufzeichnung(ctx: CliContext): DoctorCheckResult {
  const status = claudeRecordingStatus(claudeSettingsFiles(ctx.env, ctx.cwd));
  if (status.abgeschaltetIn !== null) {
    return {
      ok: false,
      zeilen: [
        '[FEHLER]  Claude Code: eingetragen, aber abgeschaltet. Es wird nichts aufgezeichnet. ' +
          `Ursache in: ${status.abgeschaltetIn.pfad} (»disableAllHooks« oder »allowManagedHooksOnly«)`,
      ],
    };
  }
  const fehlend = fehlendeEreignisse(status);
  if (fehlend.length === 0) return { ok: true, zeilen: [] };
  return {
    ok: true,
    zeilen: [
      `[WARNUNG] Claude Code: für ${fehlend.join(', ')} ist kein Hook eingetragen, diese ` +
        'Ereignisse fehlen in der Akte. »auditwall install claude« trägt sie nach.',
    ],
  };
}

/**
 * Sind die Hooks eines Agenten eingetragen, und können sie laufen? Nicht eingetragen ist
 * kein Fehler, eingetragen und wirkungslos schon: Dann glaubt jemand an eine
 * Aufzeichnung, die es nicht gibt.
 */
function pruefeHooks(agent: HookAgentCli, ctx: CliContext): DoctorCheckResult {
  const zeilen: string[] = [];
  let eingetragen = false;
  let ok = true;

  for (const [bereich, pfad] of [
    ['alle Projekte', agent.nutzerdatei(ctx.env)],
    ['dieses Projekt', agent.projektdatei(ctx.cwd)],
  ] as const) {
    const wo = `${agent.name}, ${bereich}`;
    if (pfad === null) {
      zeilen.push(`[--]      ${wo}: kein Home-Verzeichnis (HOME/USERPROFILE), übersprungen.`);
      continue;
    }
    const status = inspectHooks(agent, pfad);
    const erneut = `»auditwall install ${agent.ziel}${bereich === 'alle Projekte' ? '' : ' --project'}«`;
    if (status.ineffectiveEvents.length > 0) {
      ok = false;
      zeilen.push(
        `[FEHLER]  ${wo}: Einträge in alter Form, die ${agent.name} nicht ausführt ` +
          `(${status.ineffectiveEvents.join(', ')}): ${pfad}`,
        `          Beheben mit ${erneut}.`,
      );
    }
    const hindernis = status.commands
      .map((command) => startHindernis(command, ctx.env))
      .find((text) => text !== null);
    if (hindernis !== undefined) {
      eingetragen = true;
      ok = false;
      zeilen.push(
        `[FEHLER]  ${wo}: eingetragen, aber wirkungslos. Es wird nichts aufgezeichnet: ${pfad}`,
        `          ${hindernis}`,
      );
      if (status.commands.some((command) => missingHookFiles(command).length > 0)) {
        zeilen.push(`          Neu eintragen mit ${erneut}.`);
      }
    } else if (status.installed) {
      eingetragen = true;
      zeilen.push(
        `[OK]      ${wo}: eingetragen, ${status.eventCount} Ereignis(se): ${pfad}`,
        `          Hook-Config-Hash: ${status.hookConfigHash ?? 'keiner'}`,
      );
    } else if (status.ineffectiveEvents.length === 0) {
      zeilen.push(`[--]      ${wo}: nicht eingetragen: ${pfad}`);
    }
  }

  if (!eingetragen && ok) {
    zeilen.push(
      `          Eintragen mit »auditwall install ${agent.ziel}«, für ein Projekt mit »--project«.`,
    );
  }
  if (eingetragen && agent.ziel === 'codex') {
    zeilen.push(
      '          Codex führt die Hooks erst aus, wenn du ihnen dort mit »/hooks« vertraut hast. ' +
        'Ob das geschehen ist, kann AuditWall nicht sehen.',
    );
  }
  if (eingetragen && agent.ziel === 'claude') {
    const aufzeichnung = pruefeClaudeAufzeichnung(ctx);
    ok &&= aufzeichnung.ok;
    zeilen.push(...aufzeichnung.zeilen);
  }
  return { ok, zeilen };
}

/** Führt `auditwall doctor` aus. Liefert den Exit-Code. */
export function runDoctor(
  ctx: CliContext,
  nodeVersion: string = process.version,
  platform: NodeJS.Platform = process.platform,
): number {
  const meta = cliMeta();
  const root = resolveAuditRoot(ctx.env);
  const envGesetzt =
    typeof ctx.env['AUDITWALL_HOME'] === 'string' && ctx.env['AUDITWALL_HOME'].trim() !== '';

  ctx.out(`auditwall doctor: Diagnose (Version ${meta.version})`);
  ctx.out('');

  const ergebnisse: DoctorCheckResult[] = [];
  ergebnisse.push(pruefeNodeVersion(nodeVersion));
  const rootCheck = pruefeAuditRoot(root, envGesetzt);
  ergebnisse.push(rootCheck);
  if (rootCheck.ok) {
    ergebnisse.push(pruefeKonfiguration(root));
    ergebnisse.push(pruefeAblagerechte(root, platform));
    ergebnisse.push(pruefeRegelwerk(root));
    ergebnisse.push(pruefeSchluessel(root, platform));
  } else {
    ergebnisse.push({
      ok: false,
      zeilen: ['[FEHLER]  Konfiguration/Schlüssel: übersprungen (Audit-Root nicht beschreibbar).'],
    });
  }
  ergebnisse.push(...HOOK_AGENTEN.map((agent) => pruefeHooks(agent, ctx)));

  for (const ergebnis of ergebnisse) {
    for (const zeile of ergebnis.zeilen) {
      ctx.out(zeile);
    }
  }

  const allesOk = ergebnisse.every((ergebnis) => ergebnis.ok);
  ctx.out('');
  ctx.out(
    allesOk
      ? 'Ergebnis: alle Prüfungen bestanden. AuditWall ist einsatzbereit.'
      : 'Ergebnis: mindestens eine Prüfung fehlgeschlagen, Hinweise siehe oben.',
  );
  return allesOk ? 0 : 1;
}
