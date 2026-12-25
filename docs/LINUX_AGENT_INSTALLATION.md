# Installing the Linux agent

**Target:** Ubuntu 22.04 LTS and 24.04 LTS, x86_64, with systemd. ARM64 is not built or tested.
.NET does not have to be installed; the package contains its runtime.

## Prerequisites

- A manager reachable over HTTPS with a certificate the machine trusts. For a private CA:
  `sudo cp ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`
- Migration `0091_linux_endpoints.sql` applied to the manager's database.
- An enrollment code: console > Endpoints > Add computer. It works once.

## Install

Copy `artifacts/linux` to the machine, then:

```bash
cd linux
sha256sum -c SHA256SUMS
sudo ./install.sh --manager-url https://manager.example.com
```

The script asks for the enrollment code without showing it. For unattended installation put the code in a
root-only file and pass `--enrollment-code-file /root/code`. It is never accepted as an argument, because
other users can read command lines. After registration the stored code is erased.

By hand, without the script:

```bash
sudo apt install ./deb/aegis-dlp-agent.deb
sudo nano /etc/aegis-dlp/agent.json              # set ManagerBaseUrl
sudo nano /etc/aegis-dlp/enrollment-code         # one line: the code
sudo systemctl enable --now aegis-dlp-agent
```

## Check

```bash
systemctl status aegis-dlp-agent
journalctl -u aegis-dlp-agent -n 50      # "Registered with manager", "Heartbeat sent successfully"
```

The endpoint appears in the console with platform *Linux*. Select the platform to see what it supports.

## Upgrade

Put the new `aegis-dlp-agent.deb` next to `install.sh` and run `sudo ./install.sh`. Configuration, key, identity
and queued events are kept, and the endpoint is not registered again. There is no automatic update on Linux.

## Remove

```bash
sudo ./uninstall.sh            # keeps configuration, key and data
sudo ./uninstall.sh --purge    # deletes them and the service account
```

Remove the endpoint in the console too. The Windows uninstall token does not apply: on Linux, root decides.

## Problems

| Symptom | Cause |
|---|---|
| Exit status 78, no restarts | Configuration error; the journal line starts with `FATAL` |
| `plain HTTP and not localhost` | Use HTTPS. In a lab only: `--allow-insecure-http` |
| `Registration failed ... 401` | Code wrong, used or expired: write a new one to `/etc/aegis-dlp/enrollment-code`, restart |
| Only the first folders are watched | Raise `fs.inotify.max_user_watches`, see the configuration guide |
| `[BT] ... bluetooth.service is not running` | A Bluetooth policy applies to a machine without BlueZ |

## Building the package

On Ubuntu with `dotnet-sdk-8.0` and `dpkg-dev`: `agent-linux/packaging/build.sh` writes `artifacts/linux`.
