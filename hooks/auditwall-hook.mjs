#!/usr/bin/env node
/**
 * auditwall-hook.mjs — Einstiegspunkt für Claude-Code-Command-Hooks.
 *
 * Claude Code übergibt das Hook-Event als JSON über stdin. Dieser dünne Wrapper
 * reicht es an den CLI-Befehl »auditwall hook« weiter (`runCli(['hook'])`), der
 * es normalisiert, die Policy prüft und append-only in den lokalen Audit-Ordner
 * schreibt — vollständig lokal, kein Netzwerk, kein Port, keine Telemetrie.
 *
 * FAIL-OPEN: Kann die CLI nicht geladen werden (z. B. Paket nicht gebaut), darf
 * die Claude-Session NICHT zerstört werden — der Wrapper meldet den Fehler auf
 * stderr und beendet sich mit Exit 0 OHNE Entscheidungsausgabe auf stdout.
 *
 * Installation: »auditwall install claude« trägt standardmäßig das Kommando
 * »auditwall hook« ein. Wer die CLI nicht global installiert hat, kann diesen
 * Wrapper direkt als Hook-Kommando verwenden:
 *   node /abs/pfad/hooks/auditwall-hook.mjs
 *
 * Codex nutzt DENSELBEN Einstieg: »auditwall install codex« trägt
 * »auditwall hook --codex« ein. Der Flag »--codex« wird hier unverändert
 * durchgereicht (process.argv) und wählt im Runner den Codex-Adapter statt des
 * Claude-Adapters. Auch für Codex gilt Fail-open: ein Fehler zerstört die
 * Session nicht.
 */
import process from 'node:process';

try {
  const cliUrl = new URL('../packages/cli/dist/cli.js', import.meta.url);
  const { runCli } = await import(cliUrl.href);
  process.exitCode = await runCli(['hook', ...process.argv.slice(2)]);
} catch (fehler) {
  const meldung = fehler instanceof Error ? fehler.message : String(fehler);
  process.stderr.write(
    `auditwall-hook: konnte die CLI nicht laden (Session unberührt): ${meldung}\n`,
  );
  process.exitCode = 0;
}
