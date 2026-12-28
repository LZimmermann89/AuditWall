#!/usr/bin/env node
/**
 * Einstiegspunkt der auditwall-CLI (dünner Prozess-Wrapper).
 *
 * Die gesamte Logik liegt testbar in `runCli` (cli.ts). AuditWall
 * arbeitet vollständig lokal: keine Cloud-Aufrufe, kein offener Port,
 * keine Datenübertragung.
 */
import { runCli } from './cli.js';

process.exitCode = await runCli(process.argv.slice(2));
