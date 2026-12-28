/**
 * ECHTER Playwright-Electron-GUI-Smoke-Test (Klick-Interaktion gegen die
 * laufende App).
 *
 * Startet die ECHTE, gebaute App (`app-dist/main.mjs`) über Playwrights
 * `_electron.launch` gegen ein programmatisch geseedetes `AUDITWALL_HOME`
 * (siehe `helpers/seed-audit-home.ts`, gebaut ausschließlich über die echten
 * Bibliotheksfunktionen `SessionStore.openSession`/`appendEvent`/
 * `finalizeSession`) und klickt sich durch das reale, gerenderte UI:
 *
 *   Session-Liste (2 laufende Sessions gleichzeitig sichtbar, Hash-Ketten-
 *   Ausweisung gültig/ungültig) → Timeline (echte Ereignisse, echter
 *   Integritätsstatus) → Beleg-Ansicht (Felder inkl. Port-Status) →
 *   Export-Center (öffnet, ohne einen Rohdaten-Export auszulösen).
 *
 * KEIN STILLER SKIP: Fehlt ein Display oder scheitert der Electron-Start aus
 * einem display-typischen Grund, werden ALLE Tests sichtbar per
 * `test.skip(true, <Grund>)` übersprungen (plus Konsolen-Banner). Ein
 * echter Fehler (z. B. fehlendes `app-dist/main.mjs` oder ein Absturz aus
 * anderem Grund) lässt die Suite dagegen hart fehlschlagen — niemals still
 * grün.
 *
 * NICHT Teil von `npm run verify` (headless-unsicher) — eigenes Skript
 * `npm run app:e2e`, das zuerst `npm run app:build` ausführt.
 */

import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  _electron as electron,
  expect,
  test,
  type ElectronApplication,
  type Page,
} from '@playwright/test';

import { seedAuditHome, type SeedResult, type SeedSessionRef } from './helpers/seed-audit-home.js';

const HIER = path.dirname(fileURLToPath(import.meta.url));
const REPO_WURZEL = path.resolve(HIER, '..', '..');
const MAIN_MJS = path.join(REPO_WURZEL, 'app-dist', 'main.mjs');

const PRAEFIX = '[app-e2e-smoke]';

/** Fehlermuster eines display-losen Electron-Starts (Spiegel von scripts/app-runtime-noport.mjs). */
const DISPLAY_FEHLER_MUSTER =
  /cannot open display|Missing X server|no protocol specified|Gtk|GLXBadFBConfig|Failed to connect to the bus|X11|WAYLAND/i;

/** Adresse der Timeline einer Akte, wie die Session-Liste sie verlinkt. */
function timelineAdresse({ ref }: SeedSessionRef): RegExp {
  return new RegExp(`#/timeline/${encodeURIComponent(ref).replaceAll('.', '\\.')}$`);
}

let tmpHome: string | undefined;
let seed: SeedResult;
let electronApp: ElectronApplication | undefined;
let fenster: Page;
/** Nicht-null, sobald der Start display-bedingt scheiterte → alle Tests überspringen (sichtbar). */
let skipGrund: string | null = null;

test.describe.configure({ mode: 'serial' });

test.beforeAll(async () => {
  if (!existsSync(MAIN_MJS)) {
    throw new Error(
      `Gebaute App fehlt (${MAIN_MJS}). Zuerst \`npm run app:build\` ausführen: ` +
        '`npm run app:e2e` macht das automatisch, ein direkter `playwright test`-Aufruf ohne ' +
        'vorherigen Build nicht.',
    );
  }

  tmpHome = mkdtempSync(path.join(os.tmpdir(), 'auditwall-e2e-home-'));
  seed = seedAuditHome(tmpHome);

  try {
    electronApp = await electron.launch({
      args: [MAIN_MJS, `--user-data-dir=${path.join(tmpHome, 'electron')}`],
      env: { ...process.env, AUDITWALL_HOME: tmpHome },
      timeout: 45_000,
    });
  } catch (fehler) {
    const meldung = fehler instanceof Error ? fehler.message : String(fehler);
    if (DISPLAY_FEHLER_MUSTER.test(meldung)) {
      skipGrund = `Electron konnte ohne Display nicht starten: ${meldung.slice(0, 300)}`;
      console.log(`${PRAEFIX} ÜBERSPRUNGEN (${skipGrund}).`);
      return;
    }
    throw fehler; // echter Fehler — NICHT als Skip tarnen, Suite schlägt sichtbar fehl.
  }

  fenster = await electronApp.firstWindow();
  await fenster.waitForLoadState('domcontentloaded');
  // Auf das ECHTE gerenderte UI warten (Preact gemountet, Navigation sichtbar) —
  // `domcontentloaded` zeigt nur den statischen Lade-Platzhalter aus index.html.
  await fenster.getByRole('navigation', { name: 'Hauptnavigation' }).waitFor({ state: 'visible' });
  // Zwei Dialoge hängen vom Rechner ab und verdecken die Ansicht: der Einrichtungs-
  // Assistent (noch kein Agent angebunden) und die Frage nach der Aufzeichnung (es läuft
  // gerade eine Claude-Code-Sitzung). Der Test schließt sie, sobald sie erscheinen.
  for (const name of ['Einrichtung schließen', 'Schließen (nicht jetzt aufzeichnen)']) {
    const schliessen = fenster.getByRole('button', { name, exact: true });
    await fenster.addLocatorHandler(schliessen, () => schliessen.click());
  }
  console.log(`${PRAEFIX} App gestartet, AUDITWALL_HOME=${tmpHome}`);
});

test.afterAll(async () => {
  await electronApp?.close();
  if (tmpHome !== undefined) {
    rmSync(tmpHome, { recursive: true, force: true });
  }
});

test.beforeEach(() => {
  test.skip(skipGrund !== null, skipGrund ?? '');
});

test.afterEach(async ({}, testInfo) => {
  if (testInfo.status === 'failed' && electronApp !== undefined && !fenster.isClosed()) {
    const screenshot = await fenster.screenshot();
    await testInfo.attach('fehler-screenshot', { body: screenshot, contentType: 'image/png' });
  }
});

test('Session-Liste zeigt beide laufenden Sessions gleichzeitig ("läuft gerade")', async () => {
  await expect(fenster.getByRole('heading', { name: 'Session-Liste' })).toBeVisible();

  // Kern-Concurrency-Aussage der Session-Liste (src/renderer/sessions.ts: zaehleLaufende).
  await expect(fenster.getByText('2 Sessions laufen gerade.', { exact: true })).toBeVisible();

  const zeileLaufendA = fenster.locator('tr', { hasText: seed.laufendA.agentName });
  const zeileLaufendB = fenster.locator('tr', { hasText: seed.laufendB.agentName });
  await expect(zeileLaufendA.getByText('läuft gerade')).toBeVisible();
  await expect(zeileLaufendB.getByText('läuft gerade')).toBeVisible();

  // Die beiden finalisierten Sessions sind eindeutig als abgeschlossen markiert.
  const zeileSauber = fenster.locator('tr', { hasText: seed.sauber.agentName });
  const zeileManipuliert = fenster.locator('tr', { hasText: seed.manipuliert.agentName });
  await expect(zeileSauber.getByText('abgeschlossen')).toBeVisible();
  await expect(zeileManipuliert.getByText('abgeschlossen')).toBeVisible();
});

test('Session-Liste weist die manipulierte Session als „Hash-Kette ungültig" aus, die unveränderte als gültig', async () => {
  const zeileSauber = fenster.locator('tr', { hasText: seed.sauber.agentName });
  const zeileManipuliert = fenster.locator('tr', { hasText: seed.manipuliert.agentName });

  await expect(zeileSauber.locator('[aria-label="Hash-Kette gültig"]')).toBeVisible();
  await expect(zeileManipuliert.locator('[aria-label="Hash-Kette ungültig"]')).toBeVisible();
});

test('Timeline einer laufenden Session zeigt die echten Ereignisse (Klick aus der Session-Liste)', async () => {
  const zeile = fenster.locator('tr', { hasText: seed.laufendA.agentName });
  await zeile.getByRole('link', { name: 'Timeline' }).click();

  await expect(fenster).toHaveURL(timelineAdresse(seed.laufendA));
  await expect(fenster.getByRole('heading', { name: 'Session-Timeline' })).toBeVisible();

  const eintraege = fenster.locator('.timeline__eintrag');
  await expect(eintraege).toHaveCount(seed.laufendA.eventCount);
  await expect(fenster.locator('.live-status')).toContainText(
    `${seed.laufendA.eventCount} Ereignis(se) bisher`,
  );

  // Integritätsstatus der Timeline.
  await expect(fenster.getByTestId('verify-status')).toContainText('Hash-Kette gültig');
});

test('Timeline der manipulierten Session weist „Hash-Kette ungültig" aus, die saubere bleibt gültig', async () => {
  await fenster.getByRole('link', { name: 'Session-Liste', exact: true }).click();

  const zeileManipuliert = fenster.locator('tr', { hasText: seed.manipuliert.agentName });
  await zeileManipuliert.getByRole('link', { name: 'Timeline' }).click();
  await expect(fenster).toHaveURL(timelineAdresse(seed.manipuliert));
  await expect(fenster.getByTestId('verify-status')).toContainText('Hash-Kette ungültig');
  await expect(
    fenster.getByRole('list', { name: 'Warum die Hash-Kette ungültig ist' }),
  ).toBeVisible();

  await fenster.getByRole('link', { name: 'Session-Liste', exact: true }).click();
  const zeileSauber = fenster.locator('tr', { hasText: seed.sauber.agentName });
  await zeileSauber.getByRole('link', { name: 'Timeline' }).click();
  await expect(fenster).toHaveURL(timelineAdresse(seed.sauber));
  await expect(fenster.getByTestId('verify-status')).toContainText('Hash-Kette gültig');
});

test('Event-Detail nennt geänderte Dateien, der Diff-Viewer zeigt den Beleg dazu', async () => {
  await fenster.getByRole('link', { name: 'Session-Liste', exact: true }).click();
  const zeile = fenster.locator('tr', { hasText: seed.sauber.agentName });
  await zeile.getByRole('link', { name: 'Timeline' }).click();
  const eintrag = fenster.locator('.timeline__eintrag').nth(1);
  await eintrag.getByRole('link', { name: 'Detail' }).click();

  await expect(fenster.getByText('Während der Aktion geändert: 1 Datei.')).toBeVisible();
  await expect(fenster.getByText('src/preis.ts (geändert)', { exact: true })).toBeVisible();

  await fenster.getByRole('link', { name: 'Diff öffnen' }).click();
  await expect(fenster.locator('.diffzeile--add')).toContainText('+export const satz = 2;');
  await expect(fenster.locator('.diffzeile--del')).toContainText('-export const satz = 1;');

  await fenster.getByRole('link', { name: 'Alle Diffs' }).click();
  await expect(fenster.locator('.liste--diffs li')).toHaveCount(1);
});

test('Beleg-Ansicht zeigt die Pflichtfelder inkl. Port-Status „kein Port offen"', async () => {
  await fenster.getByRole('link', { name: 'Beleg-Ansicht', exact: true }).click();
  await expect(fenster.getByRole('heading', { name: 'Beleg-Ansicht' })).toBeVisible();

  // WICHTIG: `hasText` als String matcht case-insensitiv als Teilstring — damit
  // träfe "Port-Status" fälschlich auch auf "Export-Status" (enthält "port-Status"
  // als Teilstring). Deshalb hier exakt über das <dt>-Label filtern.
  const felder = fenster.locator('.feldliste .feld');
  const portFeld = felder.filter({ has: fenster.getByText('Port-Status', { exact: true }) });
  await expect(portFeld).toContainText(
    'Kein Port offen. AuditWall startet keinen Server und lauscht auf keinem Port.',
  );
  // Aggregierter Hash-Ketten-Status über alle 4 Seed-Sessions: laufendA, laufendB
  // und sauber sind gültig, nur die manipulierte Session ist ungültig.
  const hashKetteFeld = felder.filter({
    has: fenster.getByText('Hash-Ketten-Status', { exact: true }),
  });
  await expect(hashKetteFeld).toContainText('4 Session(s): 3 gültig, 1 ungültig');
  await expect(fenster.getByText('Kein Port offen: ja.', { exact: true })).toBeVisible();
});

test('Export-Center öffnet und listet alle geseedeten Sessions (ohne Rohdaten-Export auszulösen)', async () => {
  await fenster.getByRole('link', { name: 'Export-Center', exact: true }).click();
  await expect(fenster.getByRole('heading', { name: 'Export-Center' })).toBeVisible();

  const auswahl = fenster.locator('select');
  await expect(auswahl).toHaveCount(1);
  await expect(auswahl.locator('option')).toHaveCount(4);

  await expect(fenster.getByRole('button', { name: 'Audit-Pack exportieren' })).toBeVisible();
  await expect(
    fenster.getByRole('button', { name: 'Management-Report exportieren' }),
  ).toBeVisible();
  await expect(
    fenster.getByRole('button', { name: 'Readiness-Report exportieren (alle Workspaces)' }),
  ).toBeVisible();
});
