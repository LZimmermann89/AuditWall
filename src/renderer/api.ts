/**
 * Typisierter Zugriff auf die im Preload freigegebene Brücke `window.auditwall`.
 * Der Renderer kennt ausschließlich diese asynchrone API — keinen Node-,
 * fs- oder ipcRenderer-Zugriff.
 */

import type { AuditWallApi } from '../shared/channels.js';

declare global {
  interface Window {
    auditwall?: AuditWallApi;
  }
}

/** Liefert die Brücke oder wirft, falls sie (außerhalb von Electron) fehlt. */
export function getApi(): AuditWallApi {
  const api = window.auditwall;
  if (api === undefined) {
    throw new Error('Die AuditWall-Brücke ist nicht verfügbar (läuft die App in Electron?).');
  }
  return api;
}
