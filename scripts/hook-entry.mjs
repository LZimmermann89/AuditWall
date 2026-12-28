/**
 * Eigenständiger Aufzeichnungs-Hook für die verpackte AuditWall.app.
 *
 * Der Repo-Hook (`hooks/auditwall-hook.mjs`) lädt die CLI ZUR LAUFZEIT relativ
 * (`../packages/cli/dist/cli.js`) — das funktioniert im Repo, aber NICHT in einem
 * eigenständigen .app-Bundle (dort gibt es kein `packages/` daneben). Diese
 * Entry-Datei importiert `runCli` STATISCH, damit `scripts/package-macos.mjs` sie
 * per esbuild zu einer vollständig selbst-enthaltenen Datei bündeln kann — ganz
 * ohne node_modules im Bundle.
 *
 * FAIL-OPEN wie der Repo-Hook: ein Fehler zerstört die Claude-Session nie
 * (Exit 0, keine Entscheidungsausgabe auf stdout).
 */
import process from 'node:process';

import { runCli } from '../packages/cli/dist/cli.js';

try {
  process.exitCode = await runCli(['hook', ...process.argv.slice(2)]);
} catch (fehler) {
  const meldung = fehler instanceof Error ? fehler.message : String(fehler);
  process.stderr.write(`auditwall-hook: CLI-Fehler (Session unberührt): ${meldung}\n`);
  process.exitCode = 0;
}
