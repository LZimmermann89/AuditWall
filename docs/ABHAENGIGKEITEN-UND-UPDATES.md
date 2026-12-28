# Abhängigkeiten und Updates

Dieses Dokument beschreibt, **welche Fremdpakete** AuditWall nutzt, **wie** mit
ihnen umgegangen wird und **wie Updates** ablaufen. Kurz gesagt: **kein
Auto-Update, kein Phone-Home** und so wenige Abhängigkeiten wie möglich.

## 1. Kein Auto-Update, kein Phone-Home

- **Kein Auto-Updater.** Die Software aktualisiert sich **nicht** selbst. Es
  gibt keinen `autoUpdater`, keinen Hintergrund-Check auf neue Versionen, keinen
  „Nach Updates suchen"-Netzwerkaufruf. Updates sind ausschließlich **deine
  Entscheidung** (neuer Checkout oder neues Release, selbst gebaut oder installiert).
- **Kein Phone-Home / keine Telemetrie.** Es werden keinerlei Nutzungs-,
  Diagnose- oder Crash-Daten übertragen. Kein `crashReporter`-Upload, keine
  Lizenz-/Aktivierungsabfrage, kein Analytics.
- **Technisch geprüft:**
  - `scripts/assert-no-paid-gates.mjs` (Free-Forever-Guard, CI-Gate) verbietet
    Telemetrie-/Lizenz-/Phone-Home-Artefakte im Code.
  - Der Netzwerk-Isolationstest (`scripts/network-isolation-test.mjs`) führt den
    Kern-Workflow aus und schlägt fehl, sobald dabei eine Netzwerkfunktion von
    Node.js aufgerufen wird.
  - Der Laufzeit-Kein-Port-Nachweis (`scripts/app-runtime-noport.mjs`) zeigt,
    dass die gestartete App keinen Port öffnet.

## 2. Dependency-Politik

- **Minimale Fläche.** Neue Runtime-Abhängigkeiten werden vermieden. Wo es mit
  Node-Bordmitteln (`node:crypto`, `node:fs`, `node:zlib`, `node:child_process`
  …) geht, wird **kein Paket** hinzugenommen, z. B. sind SBOM-Erzeugung,
  Checksummen, ZIP-/PDF-Erzeugung und der Isolationstest **zero-dependency**.
- **Lockfile-Pflicht.** Installation ausschließlich mit `npm ci` gegen ein
  eingechecktes `package-lock.json`. Kein „Auflösen nach oben" zur Buildzeit.
- **Keine Postinstall-Skripte ohne Review.** Abhängigkeiten mit `postinstall`-/
  Lifecycle-Skripten werden vor Aufnahme geprüft. Der Kern kommt ohne solche
  Skripte aus. Die beiden Werkzeuge, die eines mitbringen (`esbuild`, `fsevents`),
  sind in `package.json` unter `allowScripts` gesperrt; sie laufen ohne.
  Ältere npm-Fassungen beachten dieses Feld nicht.
- **Lizenzprüfung.** Neue Abhängigkeiten müssen Apache-2.0-kompatibel sein
  (Code Apache-2.0, Doku CC BY 4.0).
- **`npm audit` in CI.** Hohe/kritische Schwachstellen lassen den Build
  scheitern (`npm audit --audit-level=high`, siehe `.github/workflows/ci.yml`
  und `npm run audit:hardening`).
- **CI-Bausteine auf Commit festgelegt.** Fremde GitHub-Actions stehen mit vollem
  Commit in `.github/workflows/ci.yml`, ein Test achtet darauf.
- **Neue Abhängigkeit = Begründung.** Jede Aufnahme wird begründet (Nutzen,
  Größe, Herkunft, Postinstall-Verhalten). Reine Entwicklungswerkzeuge
  (devDependencies) nur mit Begründung.

## 3. Aktuelle Runtime-Abhängigkeiten

Stand des aktuellen Quellstands. Maßgeblich ist stets das eingecheckte
`package-lock.json`.

### CLI / Kernpakete

| Paket | Version | Zweck                                                       | Herkunft |
| ----- | ------- | ----------------------------------------------------------- | -------- |
| `zod` | 4.6.7   | Schema-Validierung von Manifest/Events/Policy (fail-closed) | npm, MIT |

`zod` ist die **einzige** Fremd-Runtime-Abhängigkeit der CLI und der Kernpakete
(`audit-store`, `claude-adapter`, `policy-engine`). Die übrigen Pakete
(`redactor`, `explainer`, `codex-adapter`, `export-pack`) haben **keine**
Fremd-Runtime-Abhängigkeiten und nutzen nur Node-Bordmittel und interne
Workspace-Pakete. `policy-engine` und `explainer` beziehen die Bedeutung der
Werkzeugnamen aus `audit-store`.

### Desktop-App (Electron)

| Paket      | Version | Zweck                                        | Herkunft |
| ---------- | ------- | -------------------------------------------- | -------- |
| `preact`   | 10.29.8 | leichtgewichtige Renderer-UI (statt React)   | npm, MIT |
| `electron` | 45.8.2  | Desktop-Shell (gehärtet, s. Threat Model §6) | npm, MIT |

Hinweis zur Einordnung: `electron` steht in der `package.json` unter
`devDependencies`, ist aber die **Laufzeit** der Desktop-App und steht deshalb
hier. `esbuild` dient nur
dem **Bauen** des App-Bundles (kein Bestandteil der ausgelieferten Laufzeit).

Electron pflegt eine Linie nur rund ein halbes Jahr. Die Linie 45 wird laut
Zeitplan des Projekts bis Ende April 2027 gepflegt, danach muss die nächste folgen.
Sie braucht macOS 13 oder Windows 10 und neuer.

### Reine Entwicklungswerkzeuge (nicht ausgeliefert)

`typescript`, `vitest` (+ `@vitest/coverage-v8`), `eslint` /
`typescript-eslint`, `prettier`, `esbuild`, `@playwright/test`, `@types/node`.
Sie beeinflussen die ausgelieferte Laufzeit nicht.

Die Lizenztexte der mitgelieferten Pakete liegen in der App: `FREMDLIZENZEN.txt` für
den gebündelten Code von App und Hook, dazu die Lizenzdateien von Electron und Chromium.
Der Bau sammelt sie aus den installierten Paketen ein.

Die vollständige, transitive Stückliste steht maschinenlesbar in der **SBOM**
(`sbom.cdx.json`, CycloneDX 1.5); ihr Hash erscheint in der Beleg-Ansicht und im
`manifest.json` jeder Session (siehe [`REPRODUZIERBARKEIT.md`](./REPRODUZIERBARKEIT.md)).

## 4. Update-Ablauf für Nutzer

1. Änderungen des neuen Stands prüfen, am schnellsten im `CHANGELOG.md`.
2. Neuen Quellstand auschecken **oder** ein Release laden.
3. Signatur/Checksummen des Releases prüfen (`SHASUMS256.txt`, Ed25519-
   Signatur) bzw. selbst bauen und Build-/SBOM-Hash vergleichen.
4. `npm ci` und `npm run verify` ausführen.

Im Hintergrund läuft nichts davon: Jeden Schritt löst du selbst aus.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
