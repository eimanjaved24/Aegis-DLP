# Linux agent: security and permissions

## Account and capabilities

The service runs as `aegis-dlp`, a system account without a login shell. It never runs as root.

| Capability | Why | Without it |
|---|---|---|
| `CAP_DAC_READ_SEARCH` | Read the watched folders of other users | No file activity or PII scan in home folders |
| `CAP_SYS_PTRACE` | See which process owns a socket (`/proc/<pid>/fd`, `/proc/<pid>/exe`) | Connections have no process or user |

`CAP_DAC_READ_SEARCH` lets the process read any file on the machine. That is needed for a DLP agent and is the reason it
ignores symbolic links and takes no paths from users. The unit also sets `NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome=read-only`, a system-call filter and more: `systemd-analyze security
aegis-dlp-agent` rates it 2.8 (OK) with both optional drop-ins below installed. The service can write only to `/var/lib/aegis-dlp`.

## Optional enforcement

Both are off after installation. Each needs a setting *and* a systemd drop-in, so a policy alone cannot turn them on.

```bash
sudo mkdir -p /etc/systemd/system/aegis-dlp-agent.service.d
sudo cp /usr/share/aegis-dlp/examples/usb-authorization.conf /etc/systemd/system/aegis-dlp-agent.service.d/
sudo nano /etc/aegis-dlp/agent.json      # "AllowUsbAuthorization": true
sudo systemctl daemon-reload && sudo systemctl restart aegis-dlp-agent
```

| | USB authorization | Process termination |
|---|---|---|
| Drop-in | `usb-authorization.conf` | `process-termination.conf` |
| Adds | `CAP_DAC_OVERRIDE`, write access to `/sys/devices` | `CAP_KILL` |
| Does | Writes `0` to the device's `authorized` attribute; `1` when the policy ends | SIGTERM, then SIGKILL after 5 seconds, to one process |
| Refuses | Keyboards, mice, hubs, the system disk, and any storage when the system disk is unknown | uid below 1000, desktop and login processes, system folders, the agent, a path or start time that does not match |
| Checked | The attribute is read back | The kernel confirms the exit through a pidfd |

A stick may be mounted for a moment before it is switched off. Everything else (quarantine, file blocking, Bluetooth
remediation, firewall rules, lock, shutdown) does not exist on Linux and is answered as unsupported.

## Key and stored data

| Path | Owner, mode | Content |
|---|---|---|
| `/etc/aegis-dlp/agent.key` | root, 0400 | One base64 AES-256 key per line |
| `/etc/aegis-dlp/enrollment-code` | root, 0600 | Empty after registration |
| `/etc/aegis-dlp/agent.json` | root:aegis-dlp, 0640 | Settings, no secrets |
| `/var/lib/aegis-dlp` | aegis-dlp, 0700 | Identity with the API token, cached policy, event queues: all encrypted |

- **Creation:** the package creates the key from `/dev/urandom` at first installation. Upgrades never replace it.
- **Delivery:** systemd reads it as root and passes a private copy (`LoadCredential`). The service cannot open the original.
- **Format:** AES-256-GCM with a random nonce per record; version and key id are authenticated.
- **Rotation:** `sudo aegis-dlp-rotate-key` adds a new first key and restarts the agent. Old keys stay in the file for
  data already written. To retire them completely, purge and enrol again.
- **Recovery:** there is none without the key. If it is lost, delete `/var/lib/aegis-dlp/*`, restart with a new enrollment
  code, and remove the old endpoint in the console. Queued events are lost.
- **Limits:** this protects against other local users, copied data folders and backups that leave out `/etc/aegis-dlp`.
  It does not protect against root.

This differs from DPAPI on Windows, which ties data to the machine without a key file. Windows is unchanged.
