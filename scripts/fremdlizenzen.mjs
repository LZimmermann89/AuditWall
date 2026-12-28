/**
 * Lizenztexte der fremden Pakete, deren Code in der gebündelten App steckt. Ihre
 * Lizenzen verlangen, dass der Text bei jeder Weitergabe dabei ist.
 */

import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

const PAKETORDNER = /^.*node_modules\/(?:@[^/]+\/)?[^/]+(?=\/)/;

/**
 * Setzt den Text zusammen. Welche Pakete dazugehören, sagt esbuild selbst
 * (`metafile`). Fehlt einem Paket die Lizenzdatei, bricht der Bau ab.
 *
 * @param {readonly { inputs: Record<string, unknown> }[]} metafiles
 * @param {string} wurzel Ordner, auf den sich die Pfade in den Metafiles beziehen
 * @returns {string}
 */
export function fremdlizenzen(metafiles, wurzel) {
  const ordner = new Set(
    metafiles
      .flatMap(({ inputs }) => Object.keys(inputs))
      .map((datei) => PAKETORDNER.exec(datei)?.[0])
      .filter((treffer) => treffer !== undefined),
  );
  const abschnitte = [...ordner].map((paket) => {
    const absolut = path.resolve(wurzel, paket);
    const { name, version, license } = JSON.parse(
      readFileSync(path.join(absolut, 'package.json'), 'utf8'),
    );
    const datei = readdirSync(absolut).find((eintrag) => /^licen[cs]e(?:\.|$)/i.test(eintrag));
    if (datei === undefined) throw new Error(`${name}: Im Paket fehlt die Lizenzdatei.`);
    const text = readFileSync(path.join(absolut, datei), 'utf8').trim();
    return `${name} ${version} (${license})\n\n${text}\n`;
  });
  return [
    'AuditWall enthält Code dieser Pakete:\n',
    ...abschnitte.sort((a, b) => (a < b ? -1 : 1)),
  ].join(`\n${'-'.repeat(72)}\n\n`);
}
