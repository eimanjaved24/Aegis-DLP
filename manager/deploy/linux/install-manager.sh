#!/bin/bash
# Installs or upgrades the manager API on Ubuntu 22.04 / 24.04 from a checkout:
#   sudo manager/deploy/linux/install-manager.sh
# Needs Node.js 20 or newer. It does not touch the database, Nginx or an
# existing /etc/aegis-manager/manager.env.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
server=$(cd "$here/../../server" && pwd)
command -v node >/dev/null || { echo "Node.js is not installed." >&2; exit 1; }
[ "$(node -p 'process.versions.node.split(".")[0]')" -ge 20 ] || { echo "Node.js 20 or newer is needed (found $(node -v))." >&2; exit 1; }

getent passwd aegis-manager >/dev/null || adduser --system --group --no-create-home --home /opt/aegis-manager --shell /usr/sbin/nologin --quiet aegis-manager
install -d -m 0755 /opt/aegis-manager
new=/opt/aegis-manager/server.new
rm -rf "$new"
install -d -m 0755 "$new"
cp -r "$server/src" "$server/scripts" "$server/package.json" "$server/package-lock.json" "$new/"
(cd "$new" && npm ci --omit=dev --no-audit --no-fund)
chown -R root:root "$new"
chmod -R u=rwX,go=rX "$new"

install -d -m 0750 /etc/aegis-manager
if [ ! -e /etc/aegis-manager/manager.env ]; then
    (umask 077; tr -d '\r' < "$here/manager.env.example" > /etc/aegis-manager/manager.env)
fi
chmod 0600 /etc/aegis-manager/manager.env
tr -d '\r' < "$here/aegis-dlp-manager.service" > /etc/systemd/system/aegis-dlp-manager.service

rm -rf /opt/aegis-manager/server.old
[ ! -d /opt/aegis-manager/server ] || mv /opt/aegis-manager/server /opt/aegis-manager/server.old
mv "$new" /opt/aegis-manager/server
systemctl daemon-reload
if grep -q 'YOUR_PROJECT_REF\|your-service-role-key-here\|YOUR_KEY_HERE' /etc/aegis-manager/manager.env; then
    echo "Edit /etc/aegis-manager/manager.env, then: systemctl enable --now aegis-dlp-manager"
    exit 0
fi
systemctl enable aegis-dlp-manager
systemctl restart aegis-dlp-manager
port=$(sed -n 's/^PORT=//p' /etc/aegis-manager/manager.env); port=${port:-4000}
for _ in $(seq 1 20); do
    if curl -fsS 2>/dev/null "http://127.0.0.1:$port/health"; then echo; echo "The manager is running."; exit 0; fi
    sleep 1
done
echo "The manager did not answer. See: journalctl -u aegis-dlp-manager" >&2
exit 1
