# Release erzeugen, signieren und prüfen

Dieses Dokument beschreibt, wie Release-Dateien **erzeugt, signiert und
unabhängig geprüft** werden. Verteilt wird AuditWall als Quellcode zum Selbst-Bauen
(siehe [`REPRODUZIERBARKEIT.md`](./REPRODUZIERBARKEIT.md)). Die hier beschriebenen
Dateien sind ein Zusatz, zum Beispiel für Systeme ohne Netz. Ob ein Release sie enthält,
steht auf dessen Seite.

> Diese Doku steht unter [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).

---

## 1. Dateien eines signierten Releases

| Datei                | Zweck                                                          |
| -------------------- | -------------------------------------------------------------- |
| `auditwall*.tgz`     | npm-Pakete von CLI und Bausteinen (siehe Offline-Installation) |
| `sbom.cdx.json`      | Software-Bill-of-Materials (CycloneDX 1.5, deterministisch)    |
| `SHASUMS256.txt`     | SHA-256-Checksummen **aller** Artefakte (`sha256sum`-Format)   |
| `SHASUMS256.txt.sig` | Ed25519-Detached-Signatur über `SHASUMS256.txt` (base64)       |
| `release-pubkey.pem` | Public Key zum Prüfen der Signatur (SPKI/PEM)                  |

Optional, je nach Zielgruppe zusätzlich beigelegt:

- `management-report.html` / `readiness.html` als Beispiel-Belege (siehe
  [`docs/beispiele/`](./beispiele/), erzeugbar mit `npm run demo`),
- plattformspezifische Desktop-Builds (macOS/Windows/Linux): diese sind
  **nicht bit-für-bit reproduzierbar**.

> **Kein Code-Signing mit Herausgeberzertifikat, keine Notarisierung.** Desktop-Builds
> lösen deshalb auf macOS (Gatekeeper) und Windows (SmartScreen) eine
> **Sicherheitswarnung** aus. Sicherer ist es, AuditWall aus dem geprüften Quellcode
> selbst zu bauen ([`OFFLINE-INSTALLATION.md`](./OFFLINE-INSTALLATION.md)).

---

## 2. Signatur

Signiert wird mit **Ed25519 über Node-Bordmittel (`node:crypto`)**:

- Es braucht keine weitere Abhängigkeit und kein Netz. Dasselbe Verfahren signiert auch
  die **Audit-Packs**.
- Der Schlüssel-Fingerprint ist der SHA-256 über den SPKI-DER-Export des Public Keys
  (`sha256:aa:bb:…`), im selben Format wie bei `auditwall export` und
  `auditwall verify --pack`.
- `scripts/verify-release.mjs` prüft Signatur, Fingerprint und alle Checksummen ohne
  zusätzliches Programm.

Wer lieber mit `minisign` oder `GPG` arbeitet, findet die Befehle in Abschnitt 5.

---

## 3. Release erzeugen (Maintainer)

Voraussetzung: sauberer, geprüfter Stand.

```bash
# 1. Vollständige Selbstprüfung (offline, headless)
npm run verify              # Lint, Format, Typecheck, Tests, Guard

# 2. Deterministische SBOM erzeugen
npm run sbom:generate

# 3. Pakete packen (siehe OFFLINE-INSTALLATION.md)
mkdir -p release
npm pack --workspaces --pack-destination release/

# 4. SBOM in den Release-Ordner kopieren
cp sbom.cdx.json release/
```

Danach den Release-Ordner signieren:

```bash
# Mit dem getrennt verwahrten privaten Release-Schlüssel:
node scripts/sign-release.mjs --assets release/ --key /pfad/zu/private-key.pem
```

Das schreibt `SHASUMS256.txt`, `SHASUMS256.txt.sig` und `release-pubkey.pem` in
`release/` und gibt den **Schlüssel-Fingerprint** aus. Diesen Fingerprint
**über einen zweiten Kanal** veröffentlichen, zum Beispiel auf einer eigenen Website oder
per signierter E-Mail. Er ist der Vertrauensanker.

Der private Schlüssel gehört nie ins Repository.

### Trockenlauf (ohne echten Schlüssel)

```bash
# Erzeugt ein Wegwerf-Schlüsselpaar im Ordner, nur zum Üben:
node scripts/sign-release.mjs --assets release/ --gen-key
```

---

## 4. Release prüfen (Empfänger)

```bash
# 1. Fingerprint aus einem ZWEITEN, unabhängigen Kanal beschaffen und einsetzen:
node scripts/verify-release.mjs --assets release/ \
     --expect-fingerprint sha256:aa:bb:cc:…

# Ohne Fingerprint-Abgleich (schwächer: belegt nur „irgendwer mit dem
# passenden Schlüssel hat signiert"):
node scripts/verify-release.mjs --assets release/
```

`verify-release.mjs` prüft in dieser Reihenfolge und meldet **fail-closed**:

1. **Fingerprint** des mitgelieferten Public Keys gegen `--expect-fingerprint`
   (bei Abweichung sofort `UNGÜLTIG`, ein umsigniertes Paket fällt hier auf);
2. **Ed25519-Signatur** über die Bytes von `SHASUMS256.txt`
   (erkennt jede Änderung an der Summen-Datei);
3. **SHA-256** jeder in `SHASUMS256.txt` gelisteten Datei
   (erkennt jedes veränderte/fehlende Artefakt).

Exit-Code 0 = alles gültig, 1 = mindestens eine Prüfung fehlgeschlagen.

### Warum der Fingerprint der eigentliche Anker ist

Eine gültige Signatur zeigt nur, dass **irgendjemand** mit dem passenden privaten
Schlüssel signiert hat. Wer ein Paket verändert, kann es mit einem **neuen** Schlüssel
signieren und dessen Public Key beilegen. Erst ein **über einen zweiten Kanal
abgeglichener Fingerprint** ordnet das Paket dem Herausgeber zu
(`--expect-fingerprint`).

---

## 5. Alternative Signaturwerkzeuge (optional)

Beide signieren dieselbe `SHASUMS256.txt`. Der Empfänger braucht dann das
jeweilige Werkzeug. Auch hier gilt: den Schlüssel über einen zweiten Kanal abgleichen.

### minisign

```bash
# Schlüssel erzeugen (einmalig, getrennt verwahren):
minisign -G -p release-pubkey-minisign.pub -s minisign.key

# SHASUMS256.txt signieren:
minisign -S -s minisign.key -m release/SHASUMS256.txt
#   → erzeugt release/SHASUMS256.txt.minisig

# Empfänger prüft (Public Key über einen zweiten Kanal beschafft):
minisign -Vm release/SHASUMS256.txt -p release-pubkey-minisign.pub
# und danach die Checksummen selbst nachrechnen:
node scripts/verify-checksums.mjs check --file release/SHASUMS256.txt --base release/
```

### GPG

```bash
# SHASUMS256.txt detached signieren (ASCII-armored):
gpg --armor --detach-sign --output release/SHASUMS256.txt.asc release/SHASUMS256.txt

# Empfänger prüft (Fingerprint über einen zweiten Kanal abgeglichen):
gpg --verify release/SHASUMS256.txt.asc release/SHASUMS256.txt
node scripts/verify-checksums.mjs check --file release/SHASUMS256.txt --base release/
```

---

## 6. Versionierung, Tag und Veröffentlichung

Die Versionspolitik (SemVer) und die Änderungshistorie stehen in
[`CHANGELOG.md`](../CHANGELOG.md). Kurzfassung des Release-Schnitts:

1. `CHANGELOG.md`: den `[Unreleased]`-Block einer Version zuordnen (Datum, Version).
2. Version in den `package.json` setzen (Monorepo-Wurzel + `packages/*`),
   Lockfile aktualisieren, `npm run verify` grün.
3. Git-Tag `v<version>` setzen (z. B. `git tag -a v1.1.1 -m "…"`).
4. Bei Bedarf Release-Dateien erzeugen und signieren (Abschnitte 1 bis 3).
5. Den Fingerprint über einen zweiten Kanal veröffentlichen.

---

## 7. Checkliste (kompakt)

- [ ] `npm run verify` grün
- [ ] `npm run sbom:generate` ausgeführt
- [ ] Pakete mit `npm pack --workspaces` in `release/`
- [ ] `sbom.cdx.json` in `release/`
- [ ] `node scripts/sign-release.mjs --assets release/ --key <priv>` (echter Schlüssel)
- [ ] `node scripts/verify-release.mjs --assets release/ --expect-fingerprint <fp>` = GÜLTIG
- [ ] Fingerprint über einen zweiten Kanal veröffentlicht
- [ ] CHANGELOG-Version und Git-Tag gesetzt
