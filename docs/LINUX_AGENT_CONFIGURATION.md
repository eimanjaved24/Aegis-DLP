# Linux agent configuration

`/etc/aegis-dlp/agent.json` (root:aegis-dlp, 0640). After a change: `sudo systemctl restart aegis-dlp-agent`.
What is monitored is decided by policies in the console; this file holds only local settings.

```json
{
  "Agent": {
    "ManagerBaseUrl": "https://manager.example.com",
    "HeartbeatIntervalSeconds": 30,
    "PolicyPollIntervalSeconds": 60,
    "AllowInsecureHttp": false,
    "Linux": {
      "WatchedDirectories": [ { "Path": "/srv/finance", "LocationType": "documents" } ],
      "ExcludedDirectoryNames": [ "target" ],
      "MaxWatchesPerRoot": 8192,
      "ProcessMonitorLocalLog": false,
      "AllowUsbAuthorization": false,
      "AllowProcessTermination": false
    }
  }
}
```

| Setting (`Agent:Linux`) | Default | Meaning |
|---|---|---|
| `WatchedDirectories` | none | Extra folders. `LocationType` is `desktop`, `downloads`, `documents`, `network_drive` or `usb`; PII policies are scoped by it. System folders are refused |
| `ExcludedDirectoryNames` | none | Folder names to skip, besides `.git`, `.svn`, `.hg`, `node_modules`, `__pycache__`, `.venv`, `.cache`, `.Trash-1000`, `lost+found` |
| `MaxWatchesPerRoot` | 8192 | Most sub-folders watched below one folder |
| `SessionPollIntervalSeconds` | 5 | How often logind is read (2 to 60) |
| `ProcessMonitorLocalLog` | false | Log process start and exit to the journal: name, pid, parent, user. Never the command line. Not sent to the manager |
| `ProcessPollIntervalSeconds` | 5 | Interval for that log |
| `AllowUsbAuthorization` | false | Lets `block_usb_devices` act; also needs a drop-in, see [permissions](LINUX_SECURITY_AND_PERMISSIONS.md) |
| `AllowProcessTermination` | false | Lets `kill_process` act; also needs a drop-in |
| `DataDirectory`, `KeyFile`, `EnrollmentCodeFile` | `/var/lib/aegis-dlp`, `/etc/aegis-dlp/agent.key`, `/etc/aegis-dlp/enrollment-code` | Change the systemd unit too |

## Watched folders

- Desktop, Downloads and Documents of every logged-in user with uid 1000 or higher, SSH sessions included.
  `~/.config/user-dirs.dirs` is respected as long as it stays inside the home folder.
- Mounted USB storage, and network mounts (`cifs`, `nfs`, `sshfs`, `davfs`). Changes made on a network share by
  another computer are not visible to inotify.
- Symbolic links are neither followed nor reported.

inotify needs one watch per folder. When the limit is reached the agent logs it once and leaves deeper folders out:

```bash
echo 'fs.inotify.max_user_watches = 524288' | sudo tee /etc/sysctl.d/60-aegis-dlp.conf
sudo sysctl --system
```

If the kernel's event queue overflows, that is logged and the watches are rebuilt. The lost events are not guessed.

## E-mail files

With a phishing policy that includes e-mail, `.eml` files placed in `/var/lib/aegis-dlp/email-inbox` are analysed and
then deleted. Only root and the service can write there.

## Outgoing connections

Besides the manager, a `detect_phishing_url` policy makes the agent download public threat lists (PhishTank, URLhaus), as
on Windows. Nothing about the endpoint is sent. Set `Agent:PhishTankFeedUrl` and `Agent:PhishingBlocklistFeedUrl` to use an
internal mirror.
