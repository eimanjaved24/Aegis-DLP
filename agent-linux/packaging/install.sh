#!/bin/bash
# Installs, configures or upgrades the Aegis DLP agent on Ubuntu 22.04 / 24.04 (x86_64).
#
#   sudo ./install.sh --manager-url https://manager.example.com
#   sudo ./install.sh                 (upgrade: keeps configuration, key and data)
#
# The enrollment code is asked for, or read from --enrollment-code-file; it is
# never taken from the command line, where other users could see it.
set -euo pipefail

url="" code_file="" deb="" insecure=0
here=$(cd "$(dirname "$0")" && pwd)
while [ $# -gt 0 ]; do
    case "$1" in
        --manager-url) url=${2:?}; shift 2 ;;
        --enrollment-code-file) code_file=${2:?}; shift 2 ;;
        --deb) deb=${2:?}; shift 2 ;;
        --allow-insecure-http) insecure=1; shift ;;
        -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }
[ "$(uname -m)" = x86_64 ] || { echo "Only x86_64 is supported." >&2; exit 1; }
[ -d /run/systemd/system ] || { echo "systemd is not running." >&2; exit 1; }
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in ubuntu:22.04|ubuntu:24.04) ;; *) echo "Warning: ${PRETTY_NAME:-this system} is not Ubuntu 22.04 or 24.04." >&2 ;; esac

config=/etc/aegis-dlp/agent.json
configured=0
if [ -f "$config" ] && ! grep -q 'manager\.example\.invalid' "$config"; then configured=1; fi
if [ "$configured" = 0 ]; then
    [ -n "$url" ] || { echo "--manager-url is required for a first installation." >&2; exit 2; }
    [[ $url =~ ^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]] || { echo "Not a valid http(s) URL: $url" >&2; exit 2; }
    if [[ $url == http://* && $insecure = 0 && ! $url =~ ^http://(localhost|127\.0\.0\.1)(:|/|$) ]]; then
        echo "Plain HTTP would expose the agent's token. Use https://, or --allow-insecure-http in a lab." >&2; exit 2
    fi
    if [ -n "$code_file" ]; then code=$(head -n1 "$code_file"); else read -rsp "Enrollment code: " code; echo; fi
    [[ $code =~ ^[A-Za-z0-9-]{4,64}$ ]] || { echo "That does not look like an enrollment code." >&2; exit 2; }
elif [ -n "$url$code_file" ]; then
    echo "Already configured: --manager-url and the enrollment code are ignored (edit $config to change it)."
fi

if [ -z "$deb" ]; then
    for f in "$here/aegis-dlp-agent.deb" "$here/deb/aegis-dlp-agent.deb"; do if [ -f "$f" ]; then deb=$f; break; fi; done
fi
[ -f "$deb" ] || { echo "aegis-dlp-agent.deb not found next to this script (use --deb)." >&2; exit 1; }
# apt reads the package as its own user; a private copy keeps that working.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; chmod 0755 "$tmp"
install -m 0644 "$deb" "$tmp/aegis-dlp-agent.deb"
DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall "$tmp/aegis-dlp-agent.deb"

if [ "$configured" = 0 ]; then
    sed -i "s#https://manager\.example\.invalid#$url#" "$config"
    [ "$insecure" = 0 ] || sed -i 's/"AllowInsecureHttp": false/"AllowInsecureHttp": true/' "$config"
    printf '%s\n' "$code" > /etc/aegis-dlp/enrollment-code
fi
systemctl enable aegis-dlp-agent
systemctl restart aegis-dlp-agent

if [ "$configured" = 0 ]; then
    for _ in $(seq 1 30); do
        if [ -f /var/lib/aegis-dlp/config.json ]; then
            : > /etc/aegis-dlp/enrollment-code # single use, already spent
            echo "The agent is registered with the manager."
            exit 0
        fi
        sleep 1
    done
    echo "The service was started but has not registered yet. See: journalctl -u aegis-dlp-agent" >&2
    exit 1
fi
systemctl is-active aegis-dlp-agent
