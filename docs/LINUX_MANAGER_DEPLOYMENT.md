# Running the manager on Linux

**Target:** Ubuntu 22.04 or 24.04, x86_64, Node.js 20 or newer (tested with 24). The database stays in Supabase, so
PostgreSQL is not installed on this machine. Files used here are in `manager/deploy/linux/`.

## 1. Prerequisites

```bash
sudo apt install -y nginx curl
node -v          # must be v20 or newer; Ubuntu's own package is older, use nodejs.org or NodeSource
```

Migrations, including `0091_linux_endpoints.sql`, are applied in Supabase as before. Nothing here applies them.

## 2. API service

```bash
sudo manager/deploy/linux/install-manager.sh
sudo nano /etc/aegis-manager/manager.env
sudo manager/deploy/linux/install-manager.sh     # starts it and waits for /health
```

The script installs to `/opt/aegis-manager/server`, creates the account `aegis-manager` and a hardened systemd unit.
Running it again upgrades; the previous version stays in `/opt/aegis-manager/server.old`. It never changes an existing
`manager.env` (root, 0600).

Required values: `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `FRONTEND_ORIGIN` and
`AGENT_UPDATE_SIGNING_PRIVATE_KEY`. Paste the signing key over several lines inside the quotes: systemd does not turn
`\n` into line breaks. If Windows agents already trust an existing key, use that one instead of generating a new one.

`HOST=127.0.0.1` keeps port 4000 private. The manager believes `X-Forwarded-For` only from a proxy on the same machine
(set `TRUST_PROXY` for one elsewhere), so the per-address limits cannot be avoided by sending that header.

## 3. Console

```bash
cd manager/frontend
cp .env.example .env        # VITE_API_URL=https://manager.example.com and the Supabase URL and anon key
npm ci && npm run build
sudo mkdir -p /var/www/aegis-manager && sudo cp -r dist/. /var/www/aegis-manager/
```

The build can also be made on another machine. The anon key is public by design; never put the service role key here.

## 4. Nginx and TLS

```bash
sudo cp manager/deploy/linux/nginx.conf.example /etc/nginx/sites-available/aegis-manager
sudo nano /etc/nginx/sites-available/aegis-manager     # server name and certificate paths
sudo ln -s /etc/nginx/sites-available/aegis-manager /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo ufw allow 22,80,443/tcp && sudo ufw enable        # if you use ufw
```

## 5. Operation

| Task | Command |
|---|---|
| Health | `curl https://manager.example.com/health` returns `{"ok":true}` |
| Database check | Open the endpoint list in the console, or look for `failed:` in the log. `/health` does not test the database |
| Logs | `journalctl -u aegis-dlp-manager -f` |
| Restart | `sudo systemctl restart aegis-dlp-manager` |
| Roll back | Stop, swap `server` and `server.old` in `/opt/aegis-manager`, start |

The service starts at boot, restarts after a crash and holds no local state.
