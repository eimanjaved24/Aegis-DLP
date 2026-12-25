#!/bin/bash
# sudo ./uninstall.sh            removes the program, keeps configuration, key and data
# sudo ./uninstall.sh --purge    also deletes them and the service account (not recoverable)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }
case "${1:-}" in
    "") apt-get remove -y aegis-dlp-agent ;;
    --purge) apt-get purge -y aegis-dlp-agent ;;
    *) echo "Usage: $0 [--purge]" >&2; exit 2 ;;
esac
echo "Remove the endpoint in the console as well (Endpoints > Remove)."
