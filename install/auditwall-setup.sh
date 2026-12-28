#!/bin/sh
# AuditWall: Setup für Linux und macOS (POSIX sh)
# ================================================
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
# Aufruf:
#   ./install/auditwall-setup.sh [--check] [--help]
#     --check   Trockenlauf: nur Voraussetzungen prüfen, nichts installieren.
#     --help    Diese Hilfe.
#
# Exit-Codes: 0 = ok/bereit, 1 = Voraussetzung fehlt, 2 = Aufruf-/Baufehler.

set -eu

MIN_NODE_MAJOR=24
CHECK_ONLY=0

for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=1 ;;
    --help | -h)
      sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Fehler: Unbekannte Option »$arg«. Siehe --help." >&2
      exit 2
      ;;
  esac
done

# Repo-Wurzel = Elternordner dieses install-Skripts.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)

info() { echo "AuditWall-Setup: $1"; }
fehler() {
  echo "AuditWall-Setup FEHLER: $1" >&2
  exit "${2:-1}"
}

# --- 1. Node.js prüfen ------------------------------------------------------
if ! command -v node >/dev/null 2>&1; then
  fehler "Node.js wurde nicht gefunden. Bitte Node.js >= ${MIN_NODE_MAJOR} installieren (offiziell von nodejs.org)." 1
fi
NODE_VER=$(node -v 2>/dev/null | sed 's/^v//')
NODE_MAJOR=$(echo "$NODE_VER" | cut -d. -f1)
if [ -z "$NODE_MAJOR" ] || [ "$NODE_MAJOR" -lt "$MIN_NODE_MAJOR" ] 2>/dev/null; then
  fehler "Node.js ${NODE_VER:-unbekannt} ist zu alt, benötigt wird >= ${MIN_NODE_MAJOR}." 1
fi
info "Node.js ${NODE_VER} gefunden (>= ${MIN_NODE_MAJOR}: ok)."

CLI_BIN="$REPO_ROOT/packages/cli/dist/bin.js"

# --- 2. Zustand bestimmen ----------------------------------------------------
HAT_BUILD=0
HAT_MODULE=0
[ -f "$CLI_BIN" ] && HAT_BUILD=1
[ -d "$REPO_ROOT/node_modules" ] && HAT_MODULE=1

if [ "$CHECK_ONLY" -eq 1 ]; then
  info "Trockenlauf (--check):"
  info "  Repo-Wurzel:        $REPO_ROOT"
  info "  Bereits gebaut:     $([ "$HAT_BUILD" -eq 1 ] && echo ja || echo nein)"
  info "  node_modules da:    $([ "$HAT_MODULE" -eq 1 ] && echo ja || echo nein)"
  if [ "$HAT_BUILD" -eq 1 ]; then
    info "  => Bereit. Kein Schritt nötig."
  elif [ "$HAT_MODULE" -eq 1 ]; then
    info "  => Würde bauen: npm run build"
  else
    info "  => Würde offline installieren (npm ci --offline) und bauen."
  fi
  exit 0
fi

cd "$REPO_ROOT"

# --- 3. Bereitstellen + bauen ------------------------------------------------
if [ "$HAT_BUILD" -eq 1 ]; then
  info "Bereits gebaut, nichts zu tun."
else
  if [ "$HAT_MODULE" -eq 0 ]; then
    info "Installiere Abhängigkeiten offline (npm ci --offline) …"
    if ! npm ci --offline --no-audit --no-fund; then
      fehler "Offline-Installation fehlgeschlagen (kein npm-Cache?). Nimm ein vorgebautes Archiv oder bereite die Abhängigkeiten auf einem Rechner mit Netz vor, siehe docs/OFFLINE-INSTALLATION.md." 2
    fi
  fi
  info "Baue (npm run build) …"
  npm run build || fehler "Build fehlgeschlagen." 2
fi

[ -f "$CLI_BIN" ] || fehler "Nach dem Setup fehlt weiterhin $CLI_BIN." 2

# --- 4. Startbefehl anzeigen -------------------------------------------------
info "Fertig. AuditWall ist bereit."
echo ""
echo "  Starten (CLI):     node \"$CLI_BIN\" --help"
echo "  Selbsttest:        node \"$CLI_BIN\" doctor"
echo ""
echo "  Agent anbinden (die Hooks brauchen den Befehl »auditwall« im Suchpfad):"
echo "    npm install -g --offline \"$REPO_ROOT/packages/cli\""
echo "    auditwall install claude"
echo ""
echo "Alles lokal, es wurden keine Daten übertragen."
