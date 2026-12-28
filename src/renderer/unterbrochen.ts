/**
 * Findet eingetragene Hooks, die ein Programm oder Skript starten, das es nicht mehr
 * gibt. Solche Hooks zeichnen nichts auf, ohne dass es in der Akte auffällt. Reine
 * Logik ohne Oberfläche.
 */

import type { RecordableProject, SetupAdapter, SetupScope, SetupStatus } from '../shared/types.js';

/** Ein Eintrag, der sich mit einem der vorhandenen Aufrufe neu schreiben lässt. */
export type UnterbrocheneAufzeichnung =
  | { art: 'agent'; adapter: SetupAdapter; scope: SetupScope; name: string }
  | { art: 'projekt'; projectPath: string; name: string };

/** Alle unterbrochenen Aufzeichnungen, erst die Agenten, dann die Projekte. */
export function unterbrocheneAufzeichnungen(
  status: SetupStatus,
  projekte: readonly RecordableProject[],
): UnterbrocheneAufzeichnung[] {
  const agenten = (['claude', 'codex'] as const).flatMap((adapter) => {
    const name = adapter === 'claude' ? 'Claude Code' : 'Codex';
    const eintrag = (scope: SetupScope): UnterbrocheneAufzeichnung => ({
      art: 'agent',
      adapter,
      scope,
      name,
    });
    return [
      ...(status[adapter].brokenUser ? [eintrag('user')] : []),
      ...(status[adapter].brokenProject ? [eintrag('project')] : []),
    ];
  });
  return [
    ...agenten,
    ...projekte
      .filter((p) => p.broken)
      .map((p): UnterbrocheneAufzeichnung => ({
        art: 'projekt',
        projectPath: p.projectPath,
        name: `Projekt „${p.projectName}“`,
      })),
  ];
}

/** Namen für die Meldung, jeder nur einmal. */
export function unterbrochenText(eintraege: readonly UnterbrocheneAufzeichnung[]): string {
  return [...new Set(eintraege.map((e) => e.name))].join(', ');
}

/** Muss der Nutzer nach dem Neueintragen in Codex zustimmen? */
export function brauchtCodexZustimmung(eintraege: readonly UnterbrocheneAufzeichnung[]): boolean {
  return eintraege.some((e) => e.art === 'agent' && e.adapter === 'codex');
}
