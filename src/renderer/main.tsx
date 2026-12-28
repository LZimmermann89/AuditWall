/**
 * Renderer-Bootstrap: montiert die Preact-App in das lokale Dokument.
 * Läuft ausschließlich im gesandboxten Renderer (kein Node-Zugriff).
 */

import { render } from 'preact';

import { App } from './app.js';

const wurzel = document.getElementById('app');
if (wurzel !== null) {
  render(<App />, wurzel);
}
