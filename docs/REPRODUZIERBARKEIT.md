# Reproduzierbarkeit: erst prüfen, dann ausführen

Du kannst den Quellcode von AuditWall lesen, selbst bauen und Hashes vergleichen. Dieses
Dokument beschreibt den Weg und sagt, was reproduzierbar ist und was nicht.

## 1. Der Ablauf

1. Quellcode lesen.
2. Aus dem geprüften Quellcode **selbst bauen**.
3. Den erzeugten **Build-/SBOM-Hash** mit einem zweiten, unabhängigen
   Bau vergleichen, oder mit einem veröffentlichten Wert, falls es einen gibt.

Stimmen die Hashes überein, stammt das Ergebnis aus demselben Quellstand.

## 2. Was zuerst lesen?

- **Hash-Kette & Verify:** `packages/audit-store/src` (Append-only-Log,
  Kanonisierung, Kettenbildung), `packages/cli` (`verify`, `verify --pack`).
  Siehe [`HASH-KETTE.md`](./HASH-KETTE.md).
- **Signatur & Pack:** `packages/export-pack/src` (ZIP-Writer, Ed25519 über
  kanonische Bytes, Manifest-Verankerung des gesamten `evidence/`-Baums).
- **Kein Netzverkehr:** `scripts/network-isolation-test.mjs`,
  `scripts/app-runtime-noport.mjs`.
- **Electron-Härtung:** `src/main/main.ts`, `src/main/security.ts` (CSP,
  Isolation, Navigation-Lockdown): Checkliste in
  [`THREAT-MODEL.md`](./THREAT-MODEL.md) Abschnitt 6.
- **Keine Bezahlschranken, keine Telemetrie:** `scripts/assert-no-paid-gates.mjs`.

## 3. Selbst bauen und verifizieren

Voraussetzung: **Node.js ≥ 24**, sonst sind **keine** globalen Werkzeuge nötig.

```bash
# 1. Quellcode holen und exakt den geprüften Stand auschecken
git checkout <geprüfter-commit>

# 2. Dependencies streng nach Lockfile installieren (keine Auflösung „nach oben")
npm ci

# 3. Vollständige Selbstprüfung (offline, headless): Lint, Format, Typecheck,
#    Tests, Guard
npm run verify

# 4. SBOM deterministisch erzeugen und ihren Hash ausgeben
npm run sbom:generate
npm run sbom:hash          # → sha256:…

# 5. Checksummen im SHASUMS256-Stil erzeugen und sofort prüfen
npm run checksums:generate
npm run checksums:check    # Exit 1 bei jeder Abweichung
```

Zum Bauen der Desktop-App zusätzlich:

```bash
npm run app:build          # esbuild → app-dist/ (deterministisch, s. u.)
```

### Hash-Abgleich

- **SBOM-Hash:** Der von `npm run sbom:hash` ausgegebene Wert muss mit dem in
  der **Beleg-Ansicht** der App angezeigten und dem in `manifest.json`
  (`sbom_hash`) jeder Session geschriebenen Wert übereinstimmen. So ist die
  laufende Software an eine konkrete, prüfbare Stückliste gebunden.
- **Artefakt-Checksummen:** `SHASUMS256.txt` wird mit Node-Bordmitteln
  (`node:crypto`) erzeugt und geprüft.

## 4. Was reproduzierbar ist

### Reproduzierbar

- **SBOM** (`scripts/generate-sbom.mjs`, CycloneDX 1.5): rein aus
  `package-lock.json` abgeleitet, stabil sortiert, **ohne Zeitstempel/Zufalls-
  werte**. Gleicher Lockfile ⇒ **byte-identische** SBOM ⇒ gleicher Hash.
  Abgesichert durch `tests/unit/generate-sbom.test.ts`.
- **Checksummen** (`scripts/verify-checksums.mjs`): reine SHA-256-Berechnung
  über Dateiinhalte.
- **esbuild-Bundle der App** (`scripts/build-app.mjs`): **ohne
  Minifizierung, ohne Sourcemaps, ohne `legalComments`**. Gleiche Quelle plus
  gleiche Toolchain-Version ergeben dasselbe Bundle. Voraussetzung für
  Byte-Gleichheit ist eine **identische esbuild-/Node-Version** (per Lockfile
  bzw. `.nvmrc` fixiert).

### Nicht reproduzierbar

- **Desktop-Pakete** (macOS `.app`, Windows, Linux) samt Electron-Laufzeit und Signatur
  sind **nicht bit-für-bit reproduzierbar**.
- Die Reproduzierbarkeit hängt an der **Version der Werkzeuge** (Node, esbuild,
  Electron). Ein Vergleich sagt nur etwas aus, wenn beide Seiten die im Lockfile
  festgelegten Versionen benutzen.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
