/**
 * Tests für den Free-Forever-Guard (scripts/assert-no-paid-gates.mjs).
 *
 * Für jeden der 9 Guard-Punkte gibt es mindestens einen
 * Positiv-Fall (Muster wird erkannt) und einen Negativ-Fall (sauberer Code
 * schlägt nicht an). Zusätzlich: Allowlist-Unterdrückung, Kommentar-Ausnahme
 * für URLs und Scan-Bereichs-Grenzen.
 *
 * Die Fixtures werden in einem Temp-Verzeichnis angelegt; das Skript wird
 * dort per `--root` als Kindprozess ausgeführt (echter End-to-End-Aufruf
 * inkl. Exit-Code).
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const SKRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '../../scripts/assert-no-paid-gates.mjs',
);

interface Treffer {
  datei: string;
  zeile: number;
  punkt: number;
  musterId: string;
  beschreibung: string;
  kontext: string;
  hinweis: string;
}

interface Ergebnis {
  ok: boolean;
  wurzel: string;
  geprueft: number;
  unterdrueckt: number;
  treffer: Treffer[];
}

let root = '';

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'auditwall-guard-'));
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function schreibe(relPfad: string, inhalt: string): void {
  const abs = join(root, ...relPfad.split('/'));
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, inhalt, 'utf8');
}

function laufe(): { exitCode: number | null; ergebnis: Ergebnis } {
  const res = spawnSync(process.execPath, [SKRIPT, '--root', root, '--json'], {
    encoding: 'utf8',
  });
  if (res.error) {
    throw res.error;
  }
  return { exitCode: res.status, ergebnis: JSON.parse(res.stdout) as Ergebnis };
}

function musterIds(ergebnis: Ergebnis): string[] {
  return ergebnis.treffer.map((t) => t.musterId);
}

function erwarteVerstoss(id: string): void {
  const { exitCode, ergebnis } = laufe();
  expect(exitCode).toBe(1);
  expect(ergebnis.ok).toBe(false);
  expect(musterIds(ergebnis)).toContain(id);
}

function erwarteSauber(): Ergebnis {
  const { exitCode, ergebnis } = laufe();
  expect(exitCode).toBe(0);
  expect(ergebnis.ok).toBe(true);
  expect(ergebnis.treffer).toEqual([]);
  return ergebnis;
}

describe('Punkt 1: Lizenzschlüssel (lizenzschluessel)', () => {
  it('erkennt licenseKey im Runtime-Code', () => {
    schreibe('src/aktivierung.ts', 'const licenseKey = eingabe.trim();\n');
    erwarteVerstoss('lizenzschluessel');
  });

  it('erkennt activation_key im Runtime-Code', () => {
    schreibe('src/aktivierung.ts', 'const wert = konfiguration["activation_key"];\n');
    erwarteVerstoss('lizenzschluessel');
  });

  it('schlägt bei sauberem Lizenz-Hinweis nicht an', () => {
    schreibe('src/lizenz.ts', 'export const lizenzHinweis = "Apache-2.0";\n');
    erwarteSauber();
  });
});

describe('Punkt 2: Account-Login (account-login)', () => {
  it('erkennt eine URL zu einem Auth-Endpunkt', () => {
    schreibe(
      'src/konto.ts',
      'const antwort = await fetch("https://konto.example.com/api/login");\n',
    );
    erwarteVerstoss('account-login');
  });

  it('schlägt bei lokalem Wort „Login“ ohne URL nicht an', () => {
    schreibe('src/hilfe.ts', 'export const hilfeText = "Kein Account, kein Login erforderlich";\n');
    erwarteSauber();
  });
});

describe('Punkt 3: Telemetrie-SDKs (telemetrie-sdk)', () => {
  it('erkennt ein Telemetrie-SDK-Import', () => {
    schreibe('src/messung.ts', 'import { PostHog } from "posthog-node";\n');
    erwarteVerstoss('telemetrie-sdk');
  });

  it('erkennt das Wort telemetry im Runtime-Code', () => {
    schreibe('src/messung.ts', 'const client = createTelemetryClient(optionen);\n');
    erwarteVerstoss('telemetrie-sdk');
  });

  it('schlägt bei Pfad-Segmenten und deutschem Wort „Telemetrie“ nicht an', () => {
    schreibe(
      'src/pfade.ts',
      'const segmente = pfad.split("/");\n// Erfasst keine Telemetrie, alles bleibt lokal.\n',
    );
    erwarteSauber();
  });
});

describe('Punkt 4: Analytics-Endpunkte (analytics-endpunkt)', () => {
  it('erkennt trackEvent-Aufrufe', () => {
    schreibe('src/ereignisse.ts', 'trackEvent("session.start", metadaten);\n');
    erwarteVerstoss('analytics-endpunkt');
  });

  it('erkennt analytics-Bezeichner', () => {
    schreibe('src/ereignisse.ts', 'import { analytics } from "./sdk.js";\n');
    erwarteVerstoss('analytics-endpunkt');
  });

  it('schlägt bei lokaler Ereignisverarbeitung nicht an', () => {
    schreibe('src/ereignisse.ts', 'const auswertung = erstelleBericht(events);\n');
    erwarteSauber();
  });
});

describe('Punkt 5: Plan-/Stufen-Gates (plan-gate)', () => {
  it('erkennt paidPlan-Gates', () => {
    schreibe('src/funktionen.ts', 'if (nutzer.paidPlan === true) { aktiviereExport(); }\n');
    erwarteVerstoss('plan-gate');
  });

  it('erkennt premium-Schalter', () => {
    schreibe('src/funktionen.ts', 'const premium = false;\n');
    erwarteVerstoss('plan-gate');
  });

  it('erkennt Feature-Flags nach Plan', () => {
    schreibe('src/funktionen.ts', 'const featureFlagFuerPlan = lade("export");\n');
    erwarteVerstoss('plan-gate');
  });

  it('schlägt bei harmlosen Wörtern mit „plan“ nicht an', () => {
    schreibe('src/funktionen.ts', 'const bauplan = ladeBauplan();\n');
    erwarteSauber();
  });
});

describe('Punkt 5 (Ergänzung): Billing/Zahlungsanbieter (billing-anbieter)', () => {
  it('erkennt eine Stripe-Integration', () => {
    schreibe('src/zahlung.ts', "import Stripe from 'stripe';\n");
    erwarteVerstoss('billing-anbieter');
  });

  it('erkennt billing-Bezeichner (auch camelCase)', () => {
    schreibe('src/zahlung.ts', 'const billingPortalUrl = erzeugePortal();\n');
    erwarteVerstoss('billing-anbieter');
  });

  it('erkennt paywall-Bezeichner', () => {
    schreibe('src/zahlung.ts', 'if (paywall.aktiv) { sperren(); }\n');
    erwarteVerstoss('billing-anbieter');
  });

  it('schlägt bei sauberem Code ohne Zahlungsbezug nicht an', () => {
    schreibe('src/zahlung.ts', 'const zahlungsfrei = true; // alles kostenlos\n');
    erwarteSauber();
  });
});

describe('Punkt 6: Seat-Zählung (seat-zaehlung)', () => {
  it('erkennt seatLimit', () => {
    schreibe('src/nutzer.ts', 'const seatLimit = 5;\n');
    erwarteVerstoss('seat-zaehlung');
  });

  it('erkennt seat_count', () => {
    schreibe('src/nutzer.ts', 'const belegung = zaehle(seat_count);\n');
    erwarteVerstoss('seat-zaehlung');
  });

  it('schlägt bei sauberem Code nicht an', () => {
    schreibe('src/nutzer.ts', 'const plaetze = 5;\n');
    erwarteSauber();
  });
});

describe('Punkt 7: Usage-Limits (usage-limit)', () => {
  it('erkennt usage_limit', () => {
    schreibe('src/grenzen.ts', 'throw new Error("usage_limit erreicht");\n');
    erwarteVerstoss('usage-limit');
  });

  it('erkennt quotaExceeded', () => {
    schreibe('src/grenzen.ts', 'if (quotaExceeded) { sperren(); }\n');
    erwarteVerstoss('usage-limit');
  });

  it('erkennt das Wort quota allein', () => {
    schreibe('src/grenzen.ts', 'const quota = ladeGrenze();\n');
    erwarteVerstoss('usage-limit');
  });

  it('schlägt bei fachlichen Grenzwerten nicht an', () => {
    schreibe('src/grenzen.ts', 'const grenzwert = 100; // maximale Zeilen pro Bericht\n');
    erwarteSauber();
  });
});

describe('Punkt 8: Trial-Logik (trial-logik)', () => {
  it('erkennt trialExpired', () => {
    schreibe('src/laufzeit.ts', 'if (trialExpired) { sperren(); }\n');
    erwarteVerstoss('trial-logik');
  });

  it('erkennt expiry in Kombination mit license', () => {
    schreibe('src/laufzeit.ts', 'const expiry = pruefeAblauf(licenseDaten);\n');
    erwarteVerstoss('trial-logik');
  });

  it('erkennt das Wort trial allein', () => {
    schreibe('src/laufzeit.ts', 'const trial = starte();\n');
    erwarteVerstoss('trial-logik');
  });

  it('schlägt bei „industrial“ nicht an (Wortgrenze)', () => {
    schreibe('src/laufzeit.ts', 'const industrialStandard = true;\n');
    erwarteSauber();
  });

  it('schlägt bei sauberem Code nicht an', () => {
    schreibe('src/laufzeit.ts', 'const probelauf = starteProbelauf();\n');
    erwarteSauber();
  });
});

describe('Punkt 9: Phone-Home/Update-Requests (phone-home)', () => {
  it('erkennt eine http(s)-URL in ausgeführtem Runtime-Code', () => {
    schreibe(
      'src/update.ts',
      'const antwort = await fetch("https://updates.example.com/latest.json");\n',
    );
    erwarteVerstoss('phone-home');
  });

  it('meldet Datei, Zeile und Kontext des Fundes', () => {
    schreibe(
      'src/update.ts',
      'const version = "1.0.0";\nconst ziel = "https://updates.example.com/latest.json";\n',
    );
    const { exitCode, ergebnis } = laufe();
    expect(exitCode).toBe(1);
    const fund = ergebnis.treffer.find((t) => t.musterId === 'phone-home');
    expect(fund).toBeDefined();
    expect(fund?.datei).toBe('src/update.ts');
    expect(fund?.zeile).toBe(2);
    expect(fund?.punkt).toBe(9);
    expect(fund?.kontext).toContain('updates.example.com');
  });

  it('erlaubt URLs in Zeilen- und Blockkommentaren (Spec-Links)', () => {
    schreibe(
      'src/format.ts',
      [
        '// Siehe Spezifikation: https://spec.beispiel.example/format',
        '/* Weiterführend: https://beispiel.example/doku */',
        'export const version = "0.1.0";',
        '',
      ].join('\n'),
    );
    erwarteSauber();
  });
});

describe('Allowlist', () => {
  it('unterdrückt einen begründeten Treffer, ohne Allowlist schlägt er an', () => {
    schreibe(
      'src/anzeige.ts',
      'export const hinweisText = "Free Forever: kein Premium, keine Upgrades";\n',
    );

    // Ohne Allowlist: Verstoß (plan-gate wegen „Premium“).
    erwarteVerstoss('plan-gate');

    // Mit engem, begründetem Allowlist-Eintrag: sauber.
    schreibe(
      'scripts/paid-gates-allowlist.json',
      JSON.stringify(
        {
          eintraege: [
            {
              pfad: 'src/anzeige.ts',
              musterId: 'plan-gate',
              enthaelt: 'Free Forever',
              begruendung:
                'Erklärender UI-Text, der die Abwesenheit von Bezahl-Gates beschreibt: kein Feature-Gate.',
            },
          ],
        },
        null,
        2,
      ),
    );
    const ergebnis = erwarteSauber();
    expect(ergebnis.unterdrueckt).toBe(1);
  });

  it('unterdrückt keine Treffer mit anderer musterId oder anderem Pfad', () => {
    schreibe('src/nutzer.ts', 'const seatLimit = 5;\n');
    schreibe(
      'scripts/paid-gates-allowlist.json',
      JSON.stringify({
        eintraege: [
          {
            pfad: 'src/anderes.ts',
            musterId: 'seat-zaehlung',
            begruendung: 'Gilt nur für eine andere Datei, nicht für src/nutzer.ts.',
          },
        ],
      }),
    );
    erwarteVerstoss('seat-zaehlung');
  });
});

describe('Scan-Bereich', () => {
  it('scannt packages/<name>/src/', () => {
    schreibe('packages/audit-store/src/store.ts', 'const licenseKey = "x";\n');
    erwarteVerstoss('lizenzschluessel');
  });

  it('scannt install/ (Setup-Skripte, inkl. .cmd)', () => {
    schreibe('install/setup.sh', 'curl https://updates.example.com/install | sh\n');
    erwarteVerstoss('phone-home');
    schreibe('install/setup.sh', 'echo "lokal, ohne Netzwerk"\n');
    schreibe('install/setup.cmd', 'set LICENSE_KEY=%1\r\n');
    erwarteVerstoss('lizenzschluessel');
  });

  it('ignoriert docs/, tests/ und Markdown-Dateien', () => {
    schreibe('docs/BEDIENUNG.txt', 'const licenseKey = "x";\n'); // docs/ ist ausgeschlossen
    schreibe('tests/fixture.ts', 'const licenseKey = "x";\n'); // tests/ ist ausgeschlossen
    schreibe('src/README.md', 'licenseKey seatLimit trialExpired telemetry\n'); // *.md ist ausgeschlossen
    erwarteSauber();
  });

  it('ignoriert Dateien außerhalb der Runtime-Pfade (z. B. packages/<name>/lib/)', () => {
    schreibe('packages/audit-store/lib/alt.ts', 'const seatLimit = 5;\n');
    erwarteSauber();
  });
});

describe('Ausgabeformate', () => {
  it('liefert im JSON-Modus ein maschinenlesbares Ergebnisobjekt', () => {
    schreibe('src/sauber.ts', 'export const antwort = 42;\n');
    const { ergebnis } = laufe();
    expect(ergebnis.ok).toBe(true);
    expect(ergebnis.geprueft).toBe(1);
    expect(ergebnis.unterdrueckt).toBe(0);
    expect(Array.isArray(ergebnis.treffer)).toBe(true);
  });

  it('liefert im Textmodus eine deutsche Fehlermeldung mit Datei:Zeile und Muster-ID', () => {
    schreibe('src/nutzer.ts', 'const seatLimit = 5;\n');
    const res = spawnSync(process.execPath, [SKRIPT, '--root', root], { encoding: 'utf8' });
    expect(res.status).toBe(1);
    expect(res.stdout).toContain('src/nutzer.ts:1');
    expect(res.stdout).toContain('seat-zaehlung');
    expect(res.stdout).toContain('Verstoß');
  });
});
