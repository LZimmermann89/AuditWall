/**
 * Reine Helfer der Beleg-Ansicht — ohne DOM, damit die
 * Vollständigkeit und Ehrlichkeit der Belegfelder als pure Funktion prüfbar ist.
 */

import { selbsttestLabel } from '../shared/selbsttest.js';
import type { BelegInfo } from '../shared/types.js';

/** Die Pflicht-Beschriftungen der Beleg-Ansicht. */
export const BELEG_PFLICHTFELDER: readonly string[] = [
  'Produktversion',
  'Build-Hash',
  'SBOM-Hash',
  'Installationspfad',
  'Audit-Datenpfad',
  'Aktive Adapter',
  'Hook-Konfiguration',
  'Port-Status',
  'Netzwerkzugriffe von AuditWall',
  'Letzter Netzwerk-Selbsttest',
  'Redaktionsmodus',
  'Hash-Ketten-Status',
  'Signaturstatus',
  'Export-Status',
];

/** Ehrlich formatierter Wert des letzten Selbsttests. */
export function letzterSelbsttestText(
  info: BelegInfo,
  formatZeit: (iso: string) => string,
): string {
  if (info.letzterSelbsttest === null) {
    return 'noch nicht durchgeführt';
  }
  const zeit = formatZeit(info.letzterSelbsttest.ranAt);
  return `${zeit}, ${selbsttestLabel(info.letzterSelbsttest.outcome)}`;
}

/** Kurzfassung des Hash-Ketten-Status über alle Sessions. */
export function hashKetteText(info: BelegInfo): string {
  const { sessions, gueltig, ungueltig } = info.hashKette;
  return `${sessions} Session(s): ${gueltig} gültig, ${ungueltig} ungültig`;
}

/**
 * Liefert für einen Selbstprüf-Test die Felder als Label/Wert-Liste. Die
 * Werte sind (Port „kein Port offen", Free-Forever etc.) und
 * enthalten keine erfundenen Nachweise.
 */
export function belegZeilen(
  info: BelegInfo,
  formatZeit: (iso: string) => string,
): { label: string; wert: string }[] {
  return [
    { label: 'Produktversion', wert: info.produktVersion },
    { label: 'Build-Hash', wert: info.buildHash ?? 'nicht hinterlegt (kein Release-Build)' },
    { label: 'SBOM-Hash', wert: info.sbomHash ?? 'nicht gefunden' },
    { label: 'Installationspfad', wert: info.installationspfad },
    { label: 'Audit-Datenpfad', wert: info.auditDatenpfad },
    {
      label: 'Aktive Adapter',
      wert: info.aktiveAdapter
        .map((a) => `${a.name}: ${a.status}. Erfassungsgrad: ${a.erfassungsgrad}`)
        .join('; '),
    },
    { label: 'Port-Status', wert: info.portHinweis },
    { label: 'Netzwerkzugriffe von AuditWall', wert: info.netzwerkHinweis },
    { label: 'Letzter Netzwerk-Selbsttest', wert: letzterSelbsttestText(info, formatZeit) },
    { label: 'Redaktionsmodus', wert: info.redaktionsmodusLabel },
    { label: 'Hash-Ketten-Status', wert: hashKetteText(info) },
    { label: 'Signaturstatus', wert: info.signaturstatus },
    { label: 'Export-Status', wert: `${info.exportStatus.packs} exportierte(s) Audit-Pack(s)` },
  ];
}
