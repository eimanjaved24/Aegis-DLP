#!/bin/bash
# Builds artifacts/linux on a Linux machine with the .NET 8 SDK and dpkg-deb:
#   agent-linux/packaging/build.sh [output directory]
# With PUBLISH_DIR set, that already published directory is packaged instead.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out=${1:-$repo/artifacts/linux}
version=$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$repo/agent-linux/EndpointDlp.Agent.Linux.csproj")
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

if [ -z "${PUBLISH_DIR:-}" ]; then
    PUBLISH_DIR=$work/publish
    dotnet publish "$repo/agent-linux/EndpointDlp.Agent.Linux.csproj" -c Release -r linux-x64 --self-contained true -p:DebugType=none -m:1 -o "$PUBLISH_DIR"
fi

root=$work/root
install -d "$root"/{DEBIAN,opt/aegis-dlp,lib/systemd/system,usr/share/aegis-dlp/examples,usr/share/doc/aegis-dlp-agent,usr/sbin}
cp -r "$PUBLISH_DIR/." "$root/opt/aegis-dlp/"
find "$root" -type d -exec chmod 0755 {} +
find "$root" -type f -exec chmod 0644 {} +
chmod 0755 "$root/opt/aegis-dlp/aegis-dlp-agent"
text() { tr -d '\r' < "$here/$1" > "$2"; chmod "$3" "$2"; }
text aegis-dlp-agent.service "$root/lib/systemd/system/aegis-dlp-agent.service" 0644
text agent.json.template "$root/usr/share/aegis-dlp/agent.json.template" 0644
text examples/usb-authorization.conf "$root/usr/share/aegis-dlp/examples/usb-authorization.conf" 0644
text examples/process-termination.conf "$root/usr/share/aegis-dlp/examples/process-termination.conf" 0644
text aegis-dlp-rotate-key "$root/usr/sbin/aegis-dlp-rotate-key" 0755
text README "$root/usr/share/doc/aegis-dlp-agent/README" 0644
for s in postinst prerm postrm; do text debian/$s "$root/DEBIAN/$s" 0755; done
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
tr -d '\r' < "$here/debian/control.in" | sed "s/@VERSION@/$version/; s/@SIZE@/$size/" > "$root/DEBIAN/control"

rm -rf "$out/agent"
install -d "$out/agent" "$out/deb"
cp -r "$PUBLISH_DIR/." "$out/agent/"
dpkg-deb --root-owner-group -Zxz --build "$root" "$out/deb/aegis-dlp-agent.deb"
text install.sh "$out/install.sh" 0755
text uninstall.sh "$out/uninstall.sh" 0755
text aegis-dlp-agent.service "$out/aegis-dlp-agent.service" 0644
text agent.json.template "$out/agent.json.template" 0644
text README "$out/README" 0644
(cd "$out" && sha256sum deb/aegis-dlp-agent.deb install.sh uninstall.sh aegis-dlp-agent.service agent.json.template > SHA256SUMS)
echo "Built $out/deb/aegis-dlp-agent.deb ($version)"
