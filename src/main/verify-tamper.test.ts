/**
 * Manipulation wird sichtbar (headless, Teil von `npm run verify`): Eine
 * finalisierte Session wird auf der Platte manipuliert; der ECHTE
 * `verifySession`-Pfad (audit-service `verifySessionResult`, denselben Code ruft
 * der IPC-Handler auf) MUSS das Ergebnis als ungültig melden. Positiv-Gegenprobe:
 * die unveränderte Session bleibt gültig.
 *
 * Die Ausweisung dieses Zustands in der UI als „Hash-Kette ungültig" prüft der
 * reine Render-Helfer {@link verifyBefund} in `src/renderer/verify.test.ts`
 * (dort mit exakt der VerifyResult-Form, die dieser Handler bei gebrochener Kette
 * liefert). Beide Tests zusammen decken „Ergebnis ungültig UND als ‚Hash-Kette
 * ungültig' ausgewiesen" ab, ohne die Projekt-Grenzen (main ↔ renderer) im
 * `tsc -b` zu überschreiten.
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { SESSION_FILES } from '@auditwall/audit-store';

import { _leereAggregatCache, verifySessionResult } from './audit-service.js';
import { hashKettenLabel } from '../shared/verify-label.js';
import { baueSession } from './testing.js';

let root: string;

beforeEach(() => {
  _leereAggregatCache();
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-tamper-'));
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

/** Liest die Zeilen einer JSONL-Datei (ohne Leerzeilen). */
function liesZeilen(datei: string): string[] {
  return readFileSync(datei, 'utf8')
    .split('\n')
    .filter((z) => z !== '');
}

describe('verifySession (echter Handler): Manipulation → ungültig', () => {
  it('meldet eine finalisierte, unveränderte Session als gültig (Positiv-Gegenprobe)', () => {
    const sessionDir = baueSession(root, {
      sessionId: 'sauber',
      anzahl: 3,
      finalisieren: true,
    });
    const ergebnis = verifySessionResult(root, path.basename(sessionDir));
    expect(ergebnis.valid).toBe(true);
    expect(ergebnis.reason).toBeNull();
    expect(ergebnis.manifestChecked).toBe(true);
    expect(ergebnis.manifestValid).toBe(true);
    // Die UI-Ausweisung dieses Zustands (reiner Helfer, ohne DOM):
    expect(hashKettenLabel(ergebnis.valid)).toBe('Hash-Kette gültig');
  });

  it('meldet eine manipulierte events.jsonl-Zeile als ungültig', () => {
    const sessionDir = baueSession(root, {
      sessionId: 'manipuliert',
      anzahl: 4,
      finalisieren: true,
    });
    const eventsPfad = path.join(sessionDir, SESSION_FILES.events);
    const zeilen = liesZeilen(eventsPfad);
    // Eine mittlere Ereigniszeile inhaltlich fälschen, die (in hash-chain.jsonl
    // gespeicherten) Hashes aber unangetastet lassen → event_hash stimmt nicht.
    const opferIndex = 2;
    const event = JSON.parse(zeilen[opferIndex] as string) as {
      tool?: { input_redacted?: { command?: string } };
    };
    event.tool = event.tool ?? {};
    event.tool.input_redacted = { command: 'rm -rf /' };
    zeilen[opferIndex] = JSON.stringify(event);
    writeFileSync(eventsPfad, `${zeilen.join('\n')}\n`);

    const ergebnis = verifySessionResult(root, path.basename(sessionDir));
    expect(ergebnis.valid).toBe(false);
    expect(ergebnis.brokenAtIndex).toBe(opferIndex);
    expect(ergebnis.reason).toContain('event_hash stimmt nicht');
    // Die UI weist genau diesen Zustand als „Hash-Kette ungültig" aus:
    expect(hashKettenLabel(ergebnis.valid)).toBe('Hash-Kette ungültig');
  });

  it('meldet eine gelöschte Ereigniszeile als ungültig', () => {
    const sessionDir = baueSession(root, {
      sessionId: 'geloescht',
      anzahl: 4,
      finalisieren: true,
    });
    const eventsPfad = path.join(sessionDir, SESSION_FILES.events);
    const zeilen = liesZeilen(eventsPfad);
    zeilen.splice(1, 1); // Ereignis 1 entfernen
    writeFileSync(eventsPfad, `${zeilen.join('\n')}\n`);

    const ergebnis = verifySessionResult(root, path.basename(sessionDir));
    expect(ergebnis.valid).toBe(false);
    expect(hashKettenLabel(ergebnis.valid)).toBe('Hash-Kette ungültig');
  });
});
