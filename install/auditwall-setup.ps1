# AuditWall: Setup für Windows (PowerShell)
# ==========================================
# Richtet AuditWall aus einem Quell- oder Release-Stand ein:
#   1. Node.js-Version prüfen (>= 24),
#   2. Abhängigkeiten offline bereitstellen,
#   3. bauen (packages dist),
#   4. Startbefehl anzeigen.
#
# Das Setup überträgt keine Daten und geht nicht ins Netz. Es braucht ein
# vorgebautes Archiv, vorhandene node_modules oder einen gefüllten npm-Cache.
# Fehlt alles drei, bricht es mit einer Meldung ab.
#
# Diese Datei beginnt mit einer Bytefolge-Marke (BOM). Windows PowerShell 5.1
# liest sie sonst in der Codepage des Systems, und Umlaute werden unlesbar.
#
# Aufruf:
#   powershell -ExecutionPolicy Bypass -File install\auditwall-setup.ps1 [-Check]

param(
  [switch]$Check,
  [switch]$Help
)

$ErrorActionPreference = 'Stop'
$MinNodeMajor = 24

if ($Help) {
  Write-Host 'AuditWall-Setup (Windows). Optionen: -Check (Trockenlauf), -Help.'
  exit 0
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path

function Info($m) { Write-Host "AuditWall-Setup: $m" }
function Fail($m, $code = 1) { Write-Error "AuditWall-Setup FEHLER: $m"; exit $code }

# --- 1. Node.js prüfen ------------------------------------------------------
$node = Get-Command node -ErrorAction SilentlyContinue
if ($null -eq $node) {
  Fail "Node.js wurde nicht gefunden. Bitte Node.js >= $MinNodeMajor installieren (offiziell von nodejs.org)." 1
}
$nodeVer = (& node -v) -replace '^v', ''
$nodeMajor = [int]($nodeVer -split '\.')[0]
if ($nodeMajor -lt $MinNodeMajor) {
  Fail "Node.js $nodeVer ist zu alt, benötigt wird >= $MinNodeMajor." 1
}
Info "Node.js $nodeVer gefunden (Minimum ${MinNodeMajor}: ok)."

$CliBin = Join-Path $RepoRoot 'packages\cli\dist\bin.js'
$HatBuild = Test-Path $CliBin
$HatModule = Test-Path (Join-Path $RepoRoot 'node_modules')

if ($Check) {
  Info 'Trockenlauf (-Check):'
  Info "  Repo-Wurzel:     $RepoRoot"
  Info ("  Bereits gebaut:  " + $(if ($HatBuild) { 'ja' } else { 'nein' }))
  Info ("  node_modules da: " + $(if ($HatModule) { 'ja' } else { 'nein' }))
  if ($HatBuild) { Info '  => Bereit. Kein Schritt nötig.' }
  elseif ($HatModule) { Info '  => Würde bauen: npm run build' }
  else { Info '  => Würde offline installieren (npm ci --offline) und bauen.' }
  exit 0
}

Set-Location $RepoRoot

# --- 3. Bereitstellen + bauen ------------------------------------------------
if ($HatBuild) {
  Info 'Bereits gebaut, nichts zu tun.'
}
else {
  if (-not $HatModule) {
    Info 'Installiere Abhängigkeiten offline (npm ci --offline) …'
    & npm ci --offline --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) {
      Fail 'Offline-Installation fehlgeschlagen (kein npm-Cache?). Siehe docs/OFFLINE-INSTALLATION.md.' 2
    }
  }
  Info 'Baue (npm run build) …'
  & npm run build
  if ($LASTEXITCODE -ne 0) { Fail 'Build fehlgeschlagen.' 2 }
}

if (-not (Test-Path $CliBin)) { Fail "Nach dem Setup fehlt weiterhin $CliBin." 2 }

Info 'Fertig. AuditWall ist bereit.'
Write-Host ''
Write-Host "  Starten (CLI):  node `"$CliBin`" --help"
Write-Host "  Selbsttest:     node `"$CliBin`" doctor"
Write-Host ''
Write-Host '  Agent anbinden (die Hooks brauchen den Befehl "auditwall" im Suchpfad):'
Write-Host "    npm install -g --offline `"$(Join-Path $RepoRoot 'packages\cli')`""
Write-Host '    auditwall install claude'
Write-Host ''
Write-Host 'Alles lokal, es wurden keine Daten übertragen.'
