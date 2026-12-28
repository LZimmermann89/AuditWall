#!/usr/bin/env node
/**
 * AuditWall: Aufzeichnung ohne Oberfläche prüfen (CI)
 * ===================================================
 *
 * Prüft, dass die Aufzeichnung OHNE GUI funktioniert: Der Aufzeichnungs-
 * Hook (`hooks/auditwall-hook.mjs`) verarbeitet ein über stdin geliefertes
 * Claude-Hook-Event rein headless — als einfacher `node`-Prozess, ohne Electron,
 * ohne Fenster, ohne offenen Port — und schreibt append-only in ein Sandbox-
 * `AUDITWALL_HOME`. Anschließend prüft die CLI (`packages/cli/dist/bin.js verify`)
 * die Hash-Kette der so entstandenen Session; das Ergebnis muss GÜLTIG sein.
 *
 * CI-typischer Lauf (mehrere Events nacheinander ⇒ EINE Session):
 *   SessionStart → UserPromptSubmit → PreToolUse(Edit) → (Datei-Edit)
 *   → PostToolUse(Edit, Git-Evidenz) → PreToolUse(Bash `rm -rf /` ⇒ BLOCK)
 *   → PreToolUse(Bash `npm test`) → PostToolUse(Bash) → Stop → SessionEnd
 *
 * Alle Events tragen dieselbe `session_id`; der Store gruppiert sie zu einer
 * einzigen Audit-Akte. Der Block (`rm -rf /`) zeigt, dass die Policy-Durchsetzung
 * (deny-Ausgabe auf stdout) auch headless greift.
 *
 * Isolation:
 *   - Sandbox-`AUDITWALL_HOME` und Sandbox-`HOME` via mkdtemp ⇒ weder ~/.claude
 *     noch die echte Audit-Wurzel (~/AuditWall) werden berührt.
 *   - Kein Netzwerk, kein Port, keine Telemetrie.
 *   - Umgebung/stdin werden IM Skript gesetzt (spawnSync {env, input}) — NICHT
 *     per Shell-Env-Prefix. Aufruf: `node scripts/verify-headless-recording.mjs`.
 *   - Deterministische Event-INHALTE (feste session_id, feste Kommandos/Prompts).
 *     Event-IDs (ULID) und `observed_at`-Zeitstempel sind echt und variieren pro
 *     Lauf.
 *
 * Voraussetzung: `npm run build` wurde ausgeführt (die packages-dist-Ordner existieren).
 *
 * Exit-Code: 0 = alle Checks grün, 1 = mind. ein Check rot.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const HIER = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HIER, '..');
const HOOK = path.join(REPO, 'hooks', 'auditwall-hook.mjs');
const CLI = path.join(REPO, 'packages', 'cli', 'dist', 'bin.js');
const STORE = path.join(REPO, 'packages', 'audit-store', 'dist', 'index.js');
const NODE = process.execPath; // der laufende node, nicht electron
const SESSION_ID = 'ci-headless-0001';

let fehlerAnzahl = 0;
const log = (m) => process.stdout.write(`${m}\n`);

/** Prüf-Helfer: protokolliert grün/rot und zählt Fehler. */
function check(bedingung, beschreibung) {
  if (bedingung) {
    log(`  [OK]   ${beschreibung}`);
  } else {
    log(`  [ROT]  ${beschreibung}`);
    fehlerAnzahl += 1;
  }
  return bedingung;
}

function fail(msg) {
  process.stderr.write(`Abbruch: ${msg}\n`);
  process.exit(1);
}

if (!existsSync(HOOK)) fail(`Hook fehlt: ${HOOK}`);
if (!existsSync(CLI) || !existsSync(STORE)) {
  fail('Gebaute Artefakte fehlen (packages-dist). Bitte zuerst »npm run build« ausführen.');
}

// --- Sandbox aufsetzen (mkdtemp) ---------------------------------------------
const sandbox = mkdtempSync(path.join(os.tmpdir(), 'auditwall-headless-'));
const auditHome = path.join(sandbox, 'audit-home'); // AUDITWALL_HOME
const fakeHome = path.join(sandbox, 'fake-home'); // HOME (schützt ~/.claude)
const workspace = path.join(sandbox, 'ci-projekt'); // cwd der »Session«
mkdirSync(auditHome, { recursive: true });
mkdirSync(fakeHome, { recursive: true });
mkdirSync(workspace, { recursive: true });

// Kindprozess-Umgebung: reale Wurzeln überschrieben, keine Netz-/Telemetrie-Vars
// nötig. PATH bleibt erhalten, damit der Hook `git` für die Diff-Evidenz findet.
const childEnv = {
  ...process.env,
  HOME: fakeHome,
  USERPROFILE: fakeHome,
  AUDITWALL_HOME: auditHome,
  // Git strikt isolieren: kein Zugriff auf die globale/systemweite gitconfig
  // des Nutzers (deterministische, saubere CI-Umgebung).
  GIT_CONFIG_GLOBAL: path.join(fakeHome, '.gitconfig'),
  GIT_CONFIG_SYSTEM: path.join(fakeHome, '.gitconfig-system'),
  GIT_TERMINAL_PROMPT: '0',
};

// --- Mini-Git-Repo als CI-Workspace (für die Datei-Diff-Evidenz) -------------
function git(args) {
  const r = spawnSync('git', args, { cwd: workspace, env: childEnv, encoding: 'utf8' });
  if (r.status !== 0) {
    process.stderr.write(`git ${args.join(' ')} fehlgeschlagen: ${r.stderr ?? ''}\n`);
  }
  return r;
}
git(['init', '-q']);
git(['config', 'user.email', 'ci@example.test']);
git(['config', 'user.name', 'CI Runner']);
git(['config', 'commit.gpgsign', 'false']);
writeFileSync(path.join(workspace, 'config.yml'), 'ci: false\n', 'utf8');
git(['add', 'config.yml']);
git(['commit', '-qm', 'init']);

// --- Hook headless über stdin füttern ----------------------------------------
/**
 * Ruft den Aufzeichnungs-Hook wie in CI auf: reiner `node`-Prozess, Event als
 * JSON über stdin, Umgebung via {env}. Liefert {code, stdout, stderr}.
 */
function runHook(ereignis) {
  const input = JSON.stringify({ cwd: workspace, session_id: SESSION_ID, ...ereignis });
  const r = spawnSync(NODE, [HOOK], { input, env: childEnv, encoding: 'utf8' });
  return { code: r.status, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() };
}

log('AuditWall: Headless-/CI-Recording-Nachweis');
log('==========================================');
log('');
log(`Sandbox            : ${sandbox}`);
log(`AUDITWALL_HOME     : ${auditHome}`);
log(`HOME (isoliert)    : ${fakeHome}`);
log(`CI-Workspace (git) : ${workspace}`);
log(`Hook (headless)    : ${HOOK}`);
log(`node-Binär         : ${NODE}`);
log(`electron im Prozess: ${process.versions.electron ?? '(keins, reiner node)'}`);
log('');
log('--- 1) CI-Lauf: mehrere Hook-Events über stdin (eine Session) ---');

// 1) SessionStart
let r = runHook({ hook_event_name: 'SessionStart', model: 'claude-opus-4' });
check(r.code === 0 && r.stdout === '', 'SessionStart aufgezeichnet (Exit 0, keine Blockade)');

// 2) UserPromptSubmit
r = runHook({
  hook_event_name: 'UserPromptSubmit',
  prompt: 'Bitte richte die CI-Pipeline ein und lasse die Tests laufen.',
});
check(r.code === 0 && r.stdout === '', 'UserPromptSubmit aufgezeichnet');

// 3) PreToolUse(Edit) — relativer Pfad im Workspace ⇒ erlaubt
r = runHook({
  hook_event_name: 'PreToolUse',
  tool_name: 'Edit',
  tool_input: { file_path: 'config.yml' },
});
check(r.code === 0 && r.stdout === '', 'PreToolUse(Edit) erlaubt (keine Blockade)');

// (der Edit findet statt)
writeFileSync(path.join(workspace, 'config.yml'), 'ci: true\nsteps:\n  - test\n', 'utf8');

// 4) PostToolUse(Edit) — Git-Diff-Evidenz
r = runHook({
  hook_event_name: 'PostToolUse',
  tool_name: 'Edit',
  tool_input: { file_path: 'config.yml' },
  tool_response: { success: true },
});
check(r.code === 0 && r.stdout === '', 'PostToolUse(Edit) aufgezeichnet (mit Git-Evidenz)');

// 5) PreToolUse(Bash `rm -rf /`) ⇒ BLOCK (deny-Ausgabe auf stdout)
r = runHook({
  hook_event_name: 'PreToolUse',
  tool_name: 'Bash',
  tool_input: { command: 'rm -rf /' },
});
let denyOk = false;
try {
  const d = JSON.parse(r.stdout);
  denyOk =
    r.code === 0 &&
    d?.hookSpecificOutput?.permissionDecision === 'deny' &&
    String(d?.hookSpecificOutput?.permissionDecisionReason ?? '').includes('block-rm-rf-root');
} catch {
  denyOk = false;
}
check(denyOk, 'PreToolUse(Bash `rm -rf /`) headless GEBLOCKT (deny, block-rm-rf-root)');

// 6) PreToolUse(Bash `npm test`) ⇒ erlaubt
r = runHook({
  hook_event_name: 'PreToolUse',
  tool_name: 'Bash',
  tool_input: { command: 'npm test' },
});
check(r.code === 0 && r.stdout === '', 'PreToolUse(Bash `npm test`) erlaubt');

// 7) PostToolUse(Bash `npm test`)
r = runHook({
  hook_event_name: 'PostToolUse',
  tool_name: 'Bash',
  tool_input: { command: 'npm test' },
  tool_response: { exit_code: 0, stdout: 'Tests  12 passed (12)' },
});
check(r.code === 0 && r.stdout === '', 'PostToolUse(Bash `npm test`) aufgezeichnet');

// 8) Stop (finale Assistant-Antwort)
r = runHook({ hook_event_name: 'Stop', last_assistant_message: 'CI eingerichtet, Tests grün.' });
check(r.code === 0 && r.stdout === '', 'Stop aufgezeichnet');

// 9) SessionEnd ⇒ finalisiert die Session (Manifest-Datei-Hashes)
r = runHook({ hook_event_name: 'SessionEnd' });
check(r.code === 0 && r.stdout === '', 'SessionEnd aufgezeichnet (Session finalisiert)');

// --- 2) Genau EINE Session, mit den erwarteten Ereignissen -------------------
log('');
log('--- 2) Ergebnis der Aufzeichnung prüfen (append-only, eine Session) ---');
const store = await import(STORE);
const sessions = store.listSessions(auditHome);
check(sessions.length === 1, `Genau eine Session entstanden (gefunden: ${sessions.length})`);
const sessionDir = sessions[0]?.sessionDir;
if (sessionDir === undefined) fail('Keine Session gefunden, die Aufzeichnung ist fehlgeschlagen.');

const events = readFileSync(path.join(sessionDir, 'events.jsonl'), 'utf8')
  .split('\n')
  .filter((z) => z.trim() !== '')
  .map((z) => JSON.parse(z));
const typen = new Set(events.map((e) => e.event_type));
log(`  Ereignisse in events.jsonl: ${events.length}`);
for (const erwartet of [
  'session.start',
  'prompt.user',
  'tool.pre',
  'tool.post',
  'policy.decision',
  'assistant.message',
  'session.end',
]) {
  check(typen.has(erwartet), `Ereignistyp vorhanden: ${erwartet}`);
}

// Der Block muss als policy.decision mit dem passenden Risiko-Signal erscheinen.
const block = events.find(
  (e) =>
    e.event_type === 'policy.decision' &&
    Array.isArray(e.risk?.signals) &&
    e.risk.signals.includes('destructive-rm-rf-root'),
);
check(block !== undefined, 'Blockade (`rm -rf /`) als policy.decision protokolliert');

// Git-Diff-Evidenz zum Edit liegt als Datei vor.
const editPost = events.find((e) => e.event_type === 'tool.post' && e.tool?.name === 'Edit');
const diffRef = editPost?.git?.diff_ref;
const diffVorhanden = typeof diffRef === 'string' && existsSync(path.join(sessionDir, diffRef));
check(diffVorhanden, `Git-Diff-Evidenz zum Edit als Datei vorhanden (${diffRef ?? 'fehlt'})`);

// Append-only-Beleg: hash-chain.jsonl existiert und hat so viele Zeilen wie Events.
const chainPfad = path.join(sessionDir, 'hash-chain.jsonl');
const chainZeilen = existsSync(chainPfad)
  ? readFileSync(chainPfad, 'utf8')
      .split('\n')
      .filter((z) => z.trim() !== '').length
  : 0;
check(
  chainZeilen === events.length,
  `Hash-Kette deckt alle Events ab (${chainZeilen} Ketten-Zeilen / ${events.length} Events)`,
);

// --- 3) verify über die CLI (headless, wie im Pipeline-Schritt) --------------
log('');
log('--- 3) verify über die CLI (`packages/cli/dist/bin.js verify`) ---');
const verify = spawnSync(NODE, [CLI, 'verify', SESSION_ID], { env: childEnv, encoding: 'utf8' });
const verifyOut = (verify.stdout ?? '').trim();
log('  ----- verify-Ausgabe (real) -----');
for (const zeile of verifyOut.split('\n')) log(`  | ${zeile}`);
log('  ---------------------------------');
check(verify.status === 0, 'verify Exit-Code 0');
check(verifyOut.includes('Hash-Kette: gültig'), 'verify meldet: Hash-Kette gültig');
check(
  verifyOut.includes('Manifest-Datei-Hashes: gültig'),
  'verify meldet: Manifest-Datei-Hashes gültig',
);
check(verifyOut.includes('Ergebnis: GÜLTIG'), 'verify meldet: Ergebnis GÜLTIG');

// --- 4) Headless-Nachweis: keine Electron-/GUI-Abhängigkeit auf dem Pfad -----
log('');
log('--- 4) Keine Electron-/GUI-Abhängigkeit auf dem Aufzeichnungspfad ---');
check(
  process.versions.electron === undefined,
  'Dieser Prozess läuft unter reinem node (kein Electron)',
);
const hookQuelle = readFileSync(HOOK, 'utf8');
// Das SUBSTANZIELLE CLI-Bundle (cli.js) prüfen, nicht den 388-Byte-bin.js-Wrapper
// — sonst wäre der Check nahezu leer und die Meldung (»cli.js«) unzutreffend.
const cliQuelle = readFileSync(path.join(REPO, 'packages', 'cli', 'dist', 'cli.js'), 'utf8');
const guiMuster = /\belectron\b|BrowserWindow|app:\/\/|createWindow/i;
check(!guiMuster.test(hookQuelle), 'Hook-Quelle referenziert kein Electron/GUI-Symbol');
check(!guiMuster.test(cliQuelle), 'CLI-Bundle (cli.js) referenziert kein Electron/GUI-Symbol');

// --- Zusammenfassung ---------------------------------------------------------
log('');
if (fehlerAnzahl === 0) {
  log('ERGEBNIS: GRÜN. Aufzeichnung ohne Oberfläche nachgewiesen (verify GÜLTIG).');
} else {
  log(`ERGEBNIS: ROT. ${fehlerAnzahl} Check(s) fehlgeschlagen.`);
}

// Sandbox aufräumen (kein Rückstand außerhalb der Wegwerf-Wurzel).
rmSync(sandbox, { recursive: true, force: true });

process.exit(fehlerAnzahl === 0 ? 0 : 1);
