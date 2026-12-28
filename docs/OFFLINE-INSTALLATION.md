# Offline- und Air-Gap-Installation

AuditWall arbeitet **lokal und offline**: kein Netzwerk, kein offener Port, keine
Telemetrie (siehe [`FREE_FOREVER.md`](../FREE_FOREVER.md) und
[`NETZWERK-SELBSTTEST.md`](./NETZWERK-SELBSTTEST.md)). Es läuft deshalb auch in
**abgeschotteten (air-gapped) Umgebungen**. Dieses Dokument beschreibt, wie du es
**ohne Internetzugang** installierst und prüfst.

> Diese Doku steht unter [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).

---

## 1. Grundprinzip

Zur Laufzeit braucht AuditWall **kein Netz**. Netz wird
nur **einmalig beim Bereitstellen der Abhängigkeiten** benötigt (`npm`-Pakete).
Für Air-Gap-Systeme wird dieser Schritt auf einen Rechner **mit** Netz
verlagert. Auf das abgeschottete System kommt dann nur noch ein
**vollständiges Archiv**.

Es gibt drei Transportwege:

| Weg                      | Was wird transportiert                                         | Netz auf Zielsystem     |
| ------------------------ | -------------------------------------------------------------- | ----------------------- |
| **A** Vorgebautes Archiv | Geprüfter Stand **inkl. `node_modules` und `packages/*/dist`** | **keins**               |
| **B** Quelle + npm-Cache | Quellarchiv **+ vorbefüllter npm-Cache**                       | keins (npm nutzt Cache) |
| **C** npm-Pack-Tarballs  | Alle Workspace-`.tgz` aus `npm pack --workspaces`              | keins (lokaler Ordner)  |

---

## 2. Weg A: vorgebautes Archiv (empfohlen für Air-Gap)

**Auf einem Rechner mit Netz** (Referenzstand, geprüft):

```bash
git checkout <geprüfter-commit>
npm ci                 # Abhängigkeiten streng nach Lockfile
npm run verify         # Selbstprüfung: Lint, Format, Typecheck, Tests, Guard
npm run build          # erzeugt packages/*/dist
```

Danach den **gesamten Ordner** (inkl. `node_modules/` und `packages/*/dist/`)
zu einem Archiv packen und auf das Air-Gap-System übertragen:

```bash
tar -czf auditwall-offline.tar.gz --exclude .git .
```

**Auf dem Air-Gap-System** (kein Netz):

```bash
mkdir auditwall && tar -xzf auditwall-offline.tar.gz -C auditwall && cd auditwall
./install/auditwall-setup.sh          # findet dist ⇒ „Bereits gebaut, bereit"
# Windows:  powershell -ExecutionPolicy Bypass -File install\auditwall-setup.ps1
```

Das Setup-Skript prüft nur noch die Node-Version und meldet „bereit“. Es geht
**nicht** online. Trockenlauf vorab mit `--check` (bzw. `-Check`).

---

## 3. Weg B: Quelle + vorbefüllter npm-Cache

Wenn `node_modules` nicht mitgegeben werden soll, reicht ein **npm-Cache**:

**Rechner mit Netz:**

```bash
npm ci                                    # füllt den lokalen npm-Cache
npm config get cache                      # zeigt den Cache-Pfad (z. B. ~/.npm)
# Quellarchiv (ohne node_modules) + Cache-Ordner transportieren.
```

**Air-Gap-System:**

```bash
npm config set cache /pfad/zum/mitgebrachten/cache --location=user
./install/auditwall-setup.sh              # nutzt: npm ci --offline, dann build
```

Das Setup-Skript ruft `npm ci --offline` auf. npm bezieht dann **ausschließlich**
aus dem Cache. Fehlt er, bricht das Skript mit einer Meldung ab.

---

## 4. Weg C: npm-Pack-Tarballs

`npm pack` erzeugt pro Paket ein `.tgz`. Da die CLI
(`auditwall`) auf die Workspace-Pakete `@auditwall/*` verweist, gehören **alle**
dazu:

```bash
mkdir -p release
npm pack --workspaces --pack-destination release/
#   → release/auditwall-<version>.tgz
#   → release/auditwall-audit-store-<version>.tgz  (und die übrigen @auditwall/*)
```

Diese Tarballs plus `sbom.cdx.json` und die Signaturdateien bilden das
**Release-Asset-Bündel** (siehe [`RELEASE.md`](./RELEASE.md)). Sie werden
gemeinsam transportiert und offline aus dem lokalen Ordner installiert.

> **Grenze:** Der Tarball der CLI allein ist **nicht** lauffähig. Es braucht die
> `@auditwall/*`-Pakete und `zod`, das npm sonst aus dem Netz holt. Für abgeschottete
> Systeme ist Weg A am einfachsten. Weg C passt, wenn du die Pakete in einer eigenen
> Paketablage bereitstellst.

---

## 5. Starten

Nach dem Setup liegt die CLI unter `packages/cli/dist/bin.js`:

```bash
node packages/cli/dist/bin.js --help
node packages/cli/dist/bin.js doctor      # erzeugt lokales Schlüsselpaar, Selbsttest
```

Damit ein Agent aufgezeichnet wird, muss der Befehl `auditwall` im Suchpfad liegen,
denn ihn rufen die Hooks auf. Im Ordner von AuditWall einmal ausführen:

```bash
npm install -g --offline ./packages/cli   # verweist nur auf diesen Ordner, ohne Netz
auditwall install claude
```

Ein `alias` in der Shell genügt nicht, Agenten kennen ihn nicht. `auditwall doctor`
zeigt, ob die Hooks starten können.

---

## 6. Offline prüfen

Alle Prüfungen laufen ebenfalls lokal:

- **Signatur und Checksummen** der Release-Assets, falls das Release welche enthält:
  `node scripts/verify-release.mjs --assets release/ --expect-fingerprint <fp>`
  (siehe [`RELEASE.md`](./RELEASE.md)).
- **SBOM-Hash** gegen den in der App/Manifest angezeigten Wert:
  `npm run sbom:hash` (siehe [`REPRODUZIERBARKEIT.md`](./REPRODUZIERBARKEIT.md)).
- **Kein Netzverkehr:**
  `npm run test:isolation` für die CLI, `npm run app:test:runtime` für die App
  (siehe [`NETZWERK-SELBSTTEST.md`](./NETZWERK-SELBSTTEST.md)).

---

## 7. Zusammengefasst

- Zur **Laufzeit** arbeitet AuditWall offline.
- Der **einzige** Schritt mit Netz (Abhängigkeiten holen) lässt sich per
  vorgebautem Archiv (Weg A), npm-Cache (Weg B) oder Pack-Tarballs (Weg C)
  auf einen anderen Rechner verlagern.
- Fehlt lokal etwas, brechen die Setup-Skripte mit einer Meldung ab.
