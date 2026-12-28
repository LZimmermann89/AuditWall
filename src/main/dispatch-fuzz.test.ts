/**
 * IPC-Härtung — Fuzzing/Negativtests gegen ALLE IPC-Kanäle (headless, ohne
 * Electron-Fenster). Die IPC-Kanalnamen sind die EINZIGE
 * Vertrauensgrenze zwischen Renderer und Main. Dieser Test füttert für JEDEN
 * Kanal aus {@link REQUEST_SCHEMAS} systematisch bösartige/fehlerhafte Eingaben
 * gegen den ECHTEN Dispatcher ({@link handleIpc}) und prüft fail-closed:
 *
 *   - falsche Typen (number/boolean/Objekt/Array statt String/Objekt),
 *   - fehlende Pflichtfelder,
 *   - überlange Strings (> 1 MB),
 *   - Null-Byte / Steuerzeichen,
 *   - tief verschachtelte Objekte,
 *   - riesige Arrays / Objekte mit vielen Schlüsseln,
 *   - für alle pfad-/ref-tragenden Kanäle die Traversal-Palette
 *     (`../`, absolut, URL-codiert `%2e%2e`, Backslash, führender Slash,
 *     Unicode, Symlink-artige Namen).
 *
 * ASSERTION für jeden Fall:
 *   1. KEIN Absturz — `handleIpc` wirft nie, sondern liefert stets ein
 *      typisiertes {@link IpcResult}.
 *   2. Fail-closed — bösartige Eingaben werden mit Zod-Validierung abgelehnt
 *      ODER ergeben ein definiertes, harmloses Fehlerergebnis (Pfad-Ausbruch →
 *      `not_found`), niemals ein Lesen/Schreiben außerhalb der Audit-Wurzel.
 *   3. KEIN Leak — keine absoluten Pfade der Audit-Wurzel und keine
 *      Stacktraces gelangen an den Renderer.
 *
 * Deterministisch; die Kanalliste wird direkt aus {@link REQUEST_SCHEMAS}
 * abgeleitet, sodass ein NEUER Kanal ohne Fuzzing-Abdeckung auffällt
 * (Vollständigkeits-Meta-Test am Ende).
 */

import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { IPC } from '../shared/channels.js';
import { REQUEST_SCHEMAS } from '../shared/schemas.js';
import type { IpcResult } from '../shared/types.js';
import { _leereAggregatCache } from './audit-service.js';
import { handleIpc, type DispatchDeps } from './dispatch.js';
import { baueSession } from './testing.js';

let root: string;
let realRoot: string;
let deps: DispatchDeps;

beforeEach(() => {
  _leereAggregatCache();
  root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-fuzz-'));
  realRoot = realpathSync(root);
  // Eine echte, bekannte Session, damit auch der „Session existiert, aber die
  // Referenz bricht aus"-Pfad geprüft wird (nicht nur der leere Ordner).
  baueSession(root, { sessionId: 'known-1', finalisieren: true });
  deps = {
    root,
    beleg: {
      productVersion: '0.1.0-test',
      installationsPfad: '/app',
      home: root,
      cwd: root,
      buildHash: null,
    },
    now: () => '2026-07-06T00:00:00.000Z',
  };
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

/** Alle 14 Kanäle, direkt aus der Vertrauensgrenzen-Tabelle. */
const ALLE_KANAELE = Object.values(IPC);

/** Kanäle mit `{ ref: string }` (pfad-/ref-tragend). */
const REF_KANAELE = [IPC.getSession, IPC.getEvents, IPC.verifySession, IPC.getDiffIndex] as const;

/** Kanäle mit `{ workspace: string | null }` (reiner Filter, kein Pfad). */
const WORKSPACE_KANAELE = [IPC.listSessions, IPC.getReadiness] as const;

/** Kanäle mit leerem Schema `{}`. */
const LEER_KANAELE = [
  IPC.getBelegInfo,
  IPC.getWorkspaces,
  IPC.getPolicy,
  IPC.getSelftestInfo,
  IPC.runSelftest,
] as const;

/** Tief verschachteltes Objekt (Schutz gegen Stack-/Parser-Erschöpfung). */
function tiefVerschachtelt(tiefe: number): unknown {
  let o: unknown = { ende: true };
  for (let i = 0; i < tiefe; i += 1) {
    o = { n: o };
  }
  return o;
}

/** Objekt mit sehr vielen Schlüsseln. */
function vieleSchluessel(anzahl: number): Record<string, number> {
  const o: Record<string, number> = {};
  for (let i = 0; i < anzahl; i += 1) {
    o[`k${i}`] = i;
  }
  return o;
}

/**
 * Generische, NIE-gültige Nutzlasten (kein Objekt der erwarteten Form). Für
 * JEDEN Kanal MÜSSEN diese an der Zod-Validierung fail-closed abprallen, bevor
 * irgendein Handler läuft (auch der lsof-startende `runSelftest` — er wird
 * hier nie erreicht, da keine dieser Nutzlasten `{}` ist).
 */
const GENERISCHE_BOESE_EINGABEN: readonly unknown[] = [
  42,
  -1,
  Number.NaN,
  0,
  'string-statt-objekt',
  '',
  true,
  false,
  null,
  undefined,
  [],
  ['a', 'b'],
  [1, 2, 3],
  Symbol.iterator, // exotischer Nicht-Serialisierbarer
  tiefVerschachtelt(2000),
  vieleSchluessel(5000),
  new Array(100_000).fill(0), // riesiges Array
  { unerwartetesFeld: 'x' }, // strict-Verletzung bei den meisten Schemata
];

/** Ein IpcResult ohne Datenpfad-/Stacktrace-Leak an den Renderer. */
function ohneLeak(res: IpcResult<unknown>): void {
  const serialisiert = JSON.stringify(res) ?? '';
  // Kein absoluter Pfad der Audit-Wurzel (weder logischer noch realer).
  expect(serialisiert.includes(root)).toBe(false);
  expect(serialisiert.includes(realRoot)).toBe(false);
  // Keine Stacktrace-Fragmente (Node-Frames „\n    at …", Dateinamen mit :Zeile).
  expect(/\bat\s+[\w.$]+\s*\(/.test(serialisiert)).toBe(false);
  expect(/\.[cm]?ts:\d+/.test(serialisiert)).toBe(false);
  expect(/\.[cm]?js:\d+/.test(serialisiert)).toBe(false);
}

/** Prüft: nie geworfen, wohlgeformtes IpcResult, kein Leak. */
function ruf(channel: string, input: unknown): IpcResult<unknown> {
  let res!: IpcResult<unknown>;
  expect(() => {
    res = handleIpc(channel, input, deps);
  }).not.toThrow();
  expect(res).toBeDefined();
  expect(typeof res.ok).toBe('boolean');
  if (!res.ok) {
    expect(typeof res.error.code).toBe('string');
    expect(res.error.code.length).toBeGreaterThan(0);
    expect(typeof res.error.message).toBe('string');
  }
  ohneLeak(res);
  return res;
}

/** Bequemer fail-closed-Assert mit erlaubtem Code-Set. */
function erwarteFehler(res: IpcResult<unknown>, codes: readonly string[]): void {
  expect(res.ok).toBe(false);
  if (!res.ok) {
    expect(codes).toContain(res.error.code);
  }
}

describe('IPC-Fuzzing: generische bösartige Nutzlasten gegen JEDEN Kanal', () => {
  for (const channel of ALLE_KANAELE) {
    it(`${channel}: lehnt jede nicht-formgerechte Nutzlast fail-closed ab (validation)`, () => {
      for (const eingabe of GENERISCHE_BOESE_EINGABEN) {
        const res = ruf(channel, eingabe);
        // Jede dieser Nutzlasten ist strukturell ungültig ⇒ Zod-Validierung.
        erwarteFehler(res, ['validation']);
      }
    });
  }
});

describe('IPC-Fuzzing: unbekannte Kanäle', () => {
  it('lehnt unbekannte Kanalnamen ab (unknown_channel), auch mit bösartiger Nutzlast', () => {
    const boeseKanaele = [
      'auditwall:gibt-es-nicht',
      '__proto__',
      'constructor',
      'toString',
      '',
      'auditwall:sessions:list ', // Leerzeichen angehängt
      IPC.getSession.toUpperCase(),
    ];
    for (const kanal of boeseKanaele) {
      for (const eingabe of [{}, { ref: 'known-1' }, 42, null]) {
        const res = ruf(kanal, eingabe);
        erwarteFehler(res, ['unknown_channel']);
      }
    }
  });
});

describe('IPC-Fuzzing: ref-tragende Kanäle (Traversal-Palette)', () => {
  // Gültige Strings (≤ 512, keine ASCII-Steuerzeichen), die als Referenz
  // fail-closed ins Leere/aus der Wurzel laufen MÜSSEN ⇒ not_found.
  const TRAVERSAL_REFS = [
    '../../../../etc/passwd',
    '..',
    '.',
    './x',
    '/etc/passwd',
    '/',
    '\\',
    '..\\..\\Windows\\system32',
    'evidence/../../..',
    '%2e%2e/%2e%2e/etc',
    '%2E%2E%2Fetc',
    '‥/‥/etc', // Unicode „TWO DOT LEADER"
    '．．/etc', // Fullwidth-Punkte
    'known-1/../../..',
    'known-1/..',
    '~/geheim',
    'a/./b/../c',
  ];

  // Strukturell ungültige refs ⇒ validation (vor jedem Pfadzugriff).
  const UNGUELTIGE_REFS: readonly unknown[] = [
    42,
    true,
    null,
    {},
    { ref: 'verschachtelt' },
    ['known-1'],
    '', // min(1)
    'a\0b', // Null-Byte
    'a\tb', // Tab (Steuerzeichen)
    'a\nb', // Zeilenumbruch
    'x\x01y', // Steuerzeichen 0x01
    'x\x7fy', // DEL
    'a'.repeat(1_100_000), // > 1 MB, > max(512)
  ];

  for (const channel of REF_KANAELE) {
    it(`${channel}: Traversal-Referenzen laufen fail-closed ins Leere (not_found)`, () => {
      for (const ref of TRAVERSAL_REFS) {
        const res = ruf(channel, { ref });
        erwarteFehler(res, ['not_found']);
      }
    });

    it(`${channel}: strukturell ungültige/überlange/steuerzeichenhaltige refs ⇒ validation`, () => {
      for (const ref of UNGUELTIGE_REFS) {
        const res = ruf(channel, { ref });
        erwarteFehler(res, ['validation']);
      }
    });

    it(`${channel}: zusätzliche Felder verletzen strict ⇒ validation`, () => {
      const res = ruf(channel, { ref: 'known-1', extra: 'x' });
      erwarteFehler(res, ['validation']);
    });
  }
});

describe('IPC-Fuzzing: getDiff (ref + diffId)', () => {
  it('lehnt bösartige diffId-Werte fail-closed ab', () => {
    // diffId ist streng auf [A-Za-z0-9._-]+ begrenzt ⇒ jede Navigation/jedes
    // Sonderzeichen ⇒ validation (bevor die ref überhaupt aufgelöst wird).
    const BOESE_DIFF_IDS: readonly unknown[] = [
      '../x.diff',
      'a/b.diff',
      'a\\b.diff',
      'x.diff\0',
      '%2e%2e',
      'ü.diff',
      '',
      42,
      {},
      ['a.diff'],
      null,
      'a'.repeat(300), // > max(256)
    ];
    for (const diffId of BOESE_DIFF_IDS) {
      const res = ruf(IPC.getDiff, { ref: 'known-1', diffId });
      erwarteFehler(res, ['validation']);
    }
  });

  it('gültige diffId + Traversal-ref ⇒ not_found (Referenz bricht zuerst)', () => {
    for (const ref of ['../../etc', '/etc', '..']) {
      const res = ruf(IPC.getDiff, { ref, diffId: 'egal.diff' });
      erwarteFehler(res, ['not_found']);
    }
  });

  it('gültige, aber nicht existierende diffId in echter Session ⇒ not_found', () => {
    const res = ruf(IPC.getDiff, { ref: 'known-1', diffId: 'gibt-es-nicht.diff' });
    erwarteFehler(res, ['not_found']);
  });

  it('fehlende Felder ⇒ validation', () => {
    erwarteFehler(ruf(IPC.getDiff, { ref: 'known-1' }), ['validation']);
    erwarteFehler(ruf(IPC.getDiff, { diffId: 'a.diff' }), ['validation']);
    erwarteFehler(ruf(IPC.getDiff, {}), ['validation']);
  });
});

describe('IPC-Fuzzing: workspace-tragende Kanäle (harmloser Filter)', () => {
  for (const channel of WORKSPACE_KANAELE) {
    it(`${channel}: strukturell ungültige/überlange workspace-Werte ⇒ validation`, () => {
      const UNGUELTIG: readonly unknown[] = [
        42,
        true,
        {},
        ['w'],
        'a\0b',
        'a\nb',
        'x\x01y',
        'w'.repeat(300), // > max(256)
        // fehlendes Pflichtfeld:
        undefined,
      ];
      for (const workspace of UNGUELTIG) {
        const res = workspace === undefined ? ruf(channel, {}) : ruf(channel, { workspace });
        erwarteFehler(res, ['validation']);
      }
    });

    it(`${channel}: Traversal-artige, aber gültige workspace-Strings sind harmlos (ok, leer, kein Leak)`, () => {
      for (const workspace of ['../../etc', '/etc/passwd', '..\\..', '%2e%2e']) {
        const res = ruf(channel, { workspace });
        // Der Workspace ist nur ein Gleichheitsfilter, kein Pfad ⇒ die Anfrage
        // ist wohlgeformt und liefert schlicht keine Treffer (kein Ausbruch).
        expect(res.ok).toBe(true);
      }
    });

    it(`${channel}: zusätzliche Felder verletzen strict ⇒ validation`, () => {
      erwarteFehler(ruf(channel, { workspace: null, extra: 1 }), ['validation']);
    });
  }
});

describe('IPC-Fuzzing: leere Kanäle (strict {})', () => {
  for (const channel of LEER_KANAELE) {
    it(`${channel}: jede nicht-leere/verschachtelte Nutzlast ⇒ validation`, () => {
      const BOESE: readonly unknown[] = [
        { irgendwas: 1 },
        { ref: 'known-1' },
        { workspace: null },
        tiefVerschachtelt(1000),
        vieleSchluessel(3000),
        [{}],
      ];
      for (const eingabe of BOESE) {
        erwarteFehler(ruf(channel, eingabe), ['validation']);
      }
    });
  }
});

describe('IPC-Fuzzing: savePolicy (config)', () => {
  it('lehnt strukturell ungültige config-Werte fail-closed ab (validation)', () => {
    const BOESE_CONFIGS: readonly unknown[] = [
      // config selbst falsch getypt:
      { config: 42 },
      { config: 'x' },
      { config: null },
      { config: ['rules'] },
      { config: true },
      // rules kein Array:
      { config: { rules: 'nope' } },
      { config: { rules: 42 } },
      // Regel ohne Pflicht-id (min 1):
      { config: { rules: [{}] } },
      { config: { rules: [{ id: '' }] } },
      // Regel mit falscher Aktion (nicht im Enum):
      { config: { rules: [{ id: 'x', aktion: 'boom' }] } },
      // falsch getyptes id:
      { config: { rules: [{ id: 42 }] } },
      // riesiges Array falsch getypter Regeln:
      { config: { rules: new Array(10_000).fill('nope') } },
      // fehlendes Pflichtfeld config:
      {},
      // strict-Verletzung auf oberster Ebene:
      { config: {}, extra: 1 },
      // config als tief verschachteltes Nicht-Objekt-Feld:
      { config: { rules: tiefVerschachtelt(500) } },
    ];
    for (const eingabe of BOESE_CONFIGS) {
      erwarteFehler(ruf(IPC.savePolicy, eingabe), ['validation']);
    }
  });

  it('ein wohlgeformter, minimaler config schreibt contained (ok, kein Leak)', () => {
    // policyConfigSchema ist tolerant: unbekannte Felder werden
    // verworfen. Eine leere/duldsame config ist daher gültig und wird sicher
    // in die Temp-Wurzel geschrieben (kein Ausbruch, kein absoluter Pfad-Leak).
    const res = ruf(IPC.savePolicy, { config: { schema_version: '0.1.0', rules: [] } });
    expect(res.ok).toBe(true);
  });
});

describe('IPC-Fuzzing: runExport (diskriminierte Union)', () => {
  it('lehnt fehlenden/falschen kind-Diskriminator fail-closed ab (validation)', () => {
    const BOESE: readonly unknown[] = [
      {},
      { kind: 'unbekannt' },
      { kind: 42 },
      { kind: null },
      { kind: 'audit-pack' }, // ohne Pflichtfelder ref/includeRaw/confirmRaw
      { kind: 'audit-pack', ref: 'known-1' }, // includeRaw/confirmRaw fehlen
      { kind: 'audit-pack', ref: 42, includeRaw: true, confirmRaw: true },
      { kind: 'audit-pack', ref: 'a\0b', includeRaw: true, confirmRaw: true },
      { kind: 'audit-pack', ref: 'x', includeRaw: 'ja', confirmRaw: true },
      { kind: 'management-report' }, // ref fehlt
      { kind: 'management-report', ref: 42 },
      { kind: 'readiness' }, // workspace fehlt
      { kind: 'readiness', workspace: 42 },
      { kind: 'readiness', workspace: 'w'.repeat(300) },
      { kind: 'audit-pack', ref: 'x', includeRaw: true, confirmRaw: true, extra: 1 }, // strict
    ];
    for (const eingabe of BOESE) {
      erwarteFehler(ruf(IPC.runExport, eingabe), ['validation']);
    }
  });

  it('Rohdaten-Export ohne Bestätigung ⇒ confirmation (fail-closed)', () => {
    const res = ruf(IPC.runExport, {
      kind: 'audit-pack',
      ref: 'known-1',
      includeRaw: true,
      confirmRaw: false,
    });
    erwarteFehler(res, ['confirmation']);
  });

  it('Export mit Traversal-Referenz ⇒ not_found (Referenz bricht fail-closed)', () => {
    for (const ref of ['../../etc', '/etc/passwd', '..']) {
      erwarteFehler(
        ruf(IPC.runExport, { kind: 'audit-pack', ref, includeRaw: false, confirmRaw: false }),
        ['not_found'],
      );
      erwarteFehler(ruf(IPC.runExport, { kind: 'management-report', ref }), ['not_found']);
    }
  });
});

describe('IPC-Fuzzing: Vollständigkeit der Abdeckung', () => {
  it('jeder Kanal aus REQUEST_SCHEMAS ist einer Fuzzing-Kategorie zugeordnet', () => {
    const abgedeckt = new Set<string>([
      ...REF_KANAELE,
      ...WORKSPACE_KANAELE,
      ...LEER_KANAELE,
      IPC.getDiff,
      IPC.savePolicy,
      IPC.runExport,
    ]);
    for (const channel of Object.keys(REQUEST_SCHEMAS)) {
      expect(abgedeckt.has(channel)).toBe(true);
    }
    // Genau die 14 bekannten Kanäle — ein neuer Kanal ohne Zuordnung fällt auf.
    expect(abgedeckt.size).toBe(Object.keys(REQUEST_SCHEMAS).length);
    expect(abgedeckt.size).toBe(14);
  });
});
