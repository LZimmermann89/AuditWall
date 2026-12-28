# src/: Desktop-App (Electron)

- `main/`: Hauptprozess. Liest Akten, prüft Pfade, richtet Hooks ein und beantwortet die
  Anfragen der Oberfläche über IPC. Er öffnet keinen Port.
- `preload/`: schmale Brücke zwischen Hauptprozess und Oberfläche.
- `renderer/`: Oberfläche (Preact).
- `shared/`: gemeinsame Typen und IPC-Kontrakte.

Starten: `npm run app:start`. Eigenständige App erzeugen: `npm run app:package` (macOS),
`npm run app:package:win` (Windows). Mehr dazu in [`docs/BEDIENUNG.md`](../docs/BEDIENUNG.md).
