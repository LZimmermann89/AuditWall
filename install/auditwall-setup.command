#!/bin/sh
# AuditWall: Setup für macOS (Doppelklick im Finder)
# ===================================================
# Wechselt in den Skriptordner, ruft auditwall-setup.sh auf und reicht
# Argumente (z. B. --check) durch.

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
echo "AuditWall: macOS-Setup"
echo "========================"
sh "$SCRIPT_DIR/auditwall-setup.sh" "$@"
STATUS=$?
echo ""
echo "Fenster kann geschlossen werden. (Exit-Code: $STATUS)"
exit "$STATUS"
