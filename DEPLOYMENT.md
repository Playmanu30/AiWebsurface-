# Beginner deployment guide

This walks you from "nothing installed" to "Sentinel Surface running on a server with HTTPS". It assumes no prior Node.js or Linux experience. Copy the blocks exactly; each one states what success looks like.

If you only want to try it on your own computer, do **Part 1** and stop there.

---

## 0. What you are deploying

Two things in one process:

1. A **web dashboard** (static files in `dist/`) served by Express.
2. A **scanner API** on the same origin at `/api/*`.

You visit the dashboard in a browser, enter a URL you own, and the server performs the scan. Nothing runs on the visitor's machine.

**Before you start**

- A computer or server with **Node.js 20.11 or newer** (`node -v`).
- A terminal (PowerShell on Windows, Terminal on macOS/Linux).
- For internet-facing use: a domain name you control and permission to scan the sites you enter.

> **Authorization matters.** Only scan hosts you own or have written permission to test. The app has no way to verify that, which is why the checkbox and allowlist exist.

---

## Part 1 — Run it on your computer (development)

**Step 1. Install Node.js.** Download the LTS installer from <https://nodejs.org> and check:

```powershell
node -v
npm -v
```

Success: both print a version, Node showing `v20.11` or higher.

**Step 2. Get the project onto your machine** and open a terminal in its folder (the one containing `package.json`).

**Step 3. Install dependencies.**

```powershell
npm install
```

Success: a `node_modules` folder appears and the command ends with something like `added 200 packages`.

**Step 4. Start it.**

```powershell
npm run dev
```

Success: two lines, `Local: http://localhost:5173/` and `Sentinel scanner API listening on http://127.0.0.1:8787`.

**Step 5. Open <http://localhost:5173>.** You should see the "See the surface. Close the gaps." dashboard.

To try a scan locally, scan your machine, not a random website:

```powershell
$env:ALLOW_PRIVATE_TARGETS = "true"
$env:SENTINEL_ALLOWED_TARGETS = "localhost,127.0.0.1,::1"
npm run dev
```

Then enter `http://localhost:5173/` as the target, tick the authorization box, and run a **passive** scan. Clear those two variables again before doing anything else.

### Testing live websites

The allowlist is optional in development. If you did not set `SENTINEL_ALLOWED_TARGETS`, any public host can already be scanned — just enter the URL and tick the authorization box.

If a previous step exported an allowlist in this terminal, either remove it or widen it:

```powershell
Remove-Item Env:SENTINEL_ALLOWED_TARGETS -ErrorAction SilentlyContinue   # PowerShell
```

```bash
unset SENTINEL_ALLOWED_TARGETS                                            # bash
```

Or set it to `*` to disable the host restriction explicitly (it logs a warning at startup):

```powershell
$env:SENTINEL_ALLOWED_TARGETS = "*"
npm run dev
```

Private, loopback, and link-local targets stay blocked either way unless `ALLOW_PRIVATE_TARGETS=true`. Only scan sites you own or have written permission to test.

Stop the server with `Ctrl+C`.

---

## Part 2 — Build the production bundle

```powershell
npm ci
npm run build
```

Success: `dist/index.html` and `dist/assets/...` are written, and `dist/fonts/` contains the woff2 files.

`npm ci` is the reproducible install (it uses `package-lock.json`). `npm run build` must be repeated every time `src/`, `public/`, or `src/styles.css` changes.

---

## Part 3 — Create the settings file

The server does **not** read `.env` by itself. You either pass `--env-file=.env` or set the variables in your environment. Copy the example:

```powershell
Copy-Item .env.example .env
```

Open `.env` and set at minimum:

```ini
NODE_ENV=production
SENTINEL_USER=operator
SENTINEL_PASSWORD_HASH=<paste the hash from Part 4>
SENTINEL_ALLOWED_TARGETS=example.com
```

What the important settings mean:

| Setting | Meaning |
| --- | --- |
| `NODE_ENV=production` | Turns on the safety checks. The server refuses to start if credentials or the allowlist are missing. |
| `SENTINEL_USER` / `SENTINEL_PASSWORD_HASH` | The login for the dashboard and API (the browser shows a normal login prompt). |
| `SENTINEL_ALLOWED_TARGETS` | Which hostnames may be scanned. `example.com` also allows `app.example.com`. Comma-separate several. |
| `HOST` / `PORT` | Where the app listens. Default `127.0.0.1:8787`. Leave `HOST` as-is when a proxy is on the same machine. |
| `SENTINEL_DATA_DIR` | Where scan history and the audit log are written. Default `./data`. |
| `TRUST_PROXY` | Set to `1` when nginx/Caddy is in front, so rate limits see real client IPs. |
| `ALLOW_PRIVATE_TARGETS` | Must stay unset/`false` in production. |

---

## Part 4 — Create a password hash

Never put the plaintext password on the server. Generate a hash:

**PowerShell**

```powershell
$secret = Read-Host "Password"
$secret | node scripts/hash-password.mjs
```

**Linux / macOS**

```bash
read -rs secret && printf '%s' "$secret" | node scripts/hash-password.mjs
```

Success: one line starting with `scrypt$`. Paste it into `.env` as `SENTINEL_PASSWORD_HASH`, and leave `SENTINEL_PASSWORD` empty. Use a long, unique password (20+ characters) from a password manager.

> Keep `.env` readable only by the service user: `chmod 600 .env` on Linux.

---

## Part 5 — First production run (still on your machine)

**PowerShell**

```powershell
node --env-file=.env server/index.js
```

**Linux / macOS**

```bash
node --env-file=.env server/index.js
```

Success: four or five lines ending with the authentication and allowlist lines.

Now open <http://127.0.0.1:8787>. The browser asks for a username and password — use the values you configured. Check `/api/health` in a browser tab: it should return `{"ok":true,...}` without asking for a password.

Verify the hard failures before going further:

| Try this | Expected |
| --- | --- |
| Open the dashboard and cancel the login prompt | `401 Authentication required.` |
| Enter the right password | Dashboard loads |
| Scan `https://not-in-your-list.com` | `400 Target is outside the configured allowlist` |
| Scan `http://127.0.0.1:8787/` | `400 Private, loopback, and link-local targets are blocked` |
| Start two scans of the same host at once | The second may return `429`, depending on limits |

Stop with `Ctrl+C`.

---

## Part 6 — Run it permanently on a Linux server

Assume the app lives in `/opt/sentinel` and runs as a user called `sentinel`.

**Step 1. Install Node and copy the project.**

```bash
sudo apt update && sudo apt install -y nodejs npm git
sudo useradd --system --home /opt/sentinel --shell /usr/sbin/nologin sentinel || true
sudo mkdir -p /opt/sentinel && sudo chown sentinel:sentinel /opt/sentinel
```

Copy the project files into `/opt/sentinel`, then:

```bash
cd /opt/sentinel
sudo -u sentinel npm ci
sudo -u sentinel npm run build
sudo -u sentinel npm prune --omit=dev
```

**Step 2. Create `/opt/sentinel/.env`** as in Part 3, then:

```bash
sudo chown sentinel:sentinel /opt/sentinel/.env
sudo chmod 600 /opt/sentinel/.env
```

**Step 3. Create the service** at `/etc/systemd/system/sentinel.service`:

```ini
[Unit]
Description=Sentinel Surface
After=network-online.target

[Service]
Type=simple
User=sentinel
Group=sentinel
WorkingDirectory=/opt/sentinel
ExecStart=/usr/bin/node --env-file=/opt/sentinel/.env /opt/sentinel/server/index.js
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

If `which node` prints something other than `/usr/bin/node` (for example an `nvm` path), use that path in `ExecStart`.

**Step 4. Start it.**

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel
sudo systemctl status sentinel
```

Success: `active (running)`.

**Step 5. Read the logs.**

```bash
sudo journalctl -u sentinel -f
```

You should see the same startup lines as Part 5.

### Windows instead?

Use Task Scheduler:

1. **Create Task** → trigger **At startup**.
2. Action **Start a program**:
   - Program: `C:\Program Files\nodejs\node.exe`
   - Arguments: `--env-file=C:\sentinel\.env server\index.js`
   - Start in: `C:\sentinel`
3. Run it as a dedicated account and tick **Run whether user is logged on or not**.

Alternatively install PM2 (`npm i -g pm2`), run `pm2 start server/index.js --name sentinel --node-args="--env-file=.env"`, then `pm2 save`; automatic start on Windows needs additional tooling or a scheduled task calling `pm2 resurrect`.

---

## Part 7 — Put HTTPS in front (required for a public deployment)

The Node process speaks plain HTTP. Let nginx terminate TLS. Point a DNS `A`/`AAAA` record at the server first.

**Step 1. Install nginx and certbot.**

```bash
sudo apt install -y nginx certbot python3-certbot-nginx
```

**Step 2. Create `/etc/nginx/sites-available/sentinel`:**

```nginx
server {
    listen 80;
    server_name sentinel.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name sentinel.example.com;

    ssl_certificate     /etc/letsencrypt/live/sentinel.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sentinel.example.com/privkey.pem;

    client_max_body_size 1m;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
    }
}
```

**Step 3. Enable it and get a certificate.**

```bash
sudo ln -s /etc/nginx/sites-available/sentinel /etc/nginx/sites-enabled/sentinel
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d sentinel.example.com
```

**Step 4. Tell the app it is behind a proxy.** Add to `.env`:

```ini
TRUST_PROXY=1
```

Then `sudo systemctl restart sentinel`.

Success: `https://sentinel.example.com` shows the login prompt with a valid padlock.

**Caddy alternative** (automatic certificates, much shorter config):

```
sentinel.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

Still set `TRUST_PROXY=1` and restart the service.

---

## Part 8 — Allowlist your domains

`SENTINEL_ALLOWED_TARGETS` is the list of hosts the scanner may touch. Examples:

```ini
# one domain and all of its subdomains
SENTINEL_ALLOWED_TARGETS=example.com

# several, including a staging host and a direct IP
SENTINEL_ALLOWED_TARGETS=example.com,staging.example.com,203.0.113.10
```

Rules:

- A bare domain covers its subdomains (`example.com` allows `app.example.com`).
- `notexample.com` is **not** matched by `example.com`.
- IP addresses and `localhost` must be listed exactly; IPv6 loopback is `::1` (enter targets as `http://[::1]:port/`).
- `*` on its own disables the host restriction. It is logged as a warning; list real domains for any instance others can reach.
- Changes require a restart.

---

## Part 9 — Day-two operations

**Logs**

- App: `sudo journalctl -u sentinel -f`
- Audit trail (who scanned what, when): `data/audit.log`, one JSON object per line.
- Proxy: `/var/log/nginx/access.log` and `error.log`.

**Backups** — copy `.env` (secret) and `data/history.json`. The audit log can be rotated or archived.

**Updating**

```bash
cd /opt/sentinel
sudo -u sentinel npm ci
sudo -u sentinel npm run build
sudo -u sentinel npm prune --omit=dev
sudo systemctl restart sentinel
```

**Changing the password** — generate a new hash, replace `SENTINEL_PASSWORD_HASH`, restart. There are no sessions to invalidate.

**Changing the port** — set `PORT` in `.env`, restart, and update `proxy_pass` in nginx.

---

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `EADDRINUSE` on start | Something already uses the port | `sudo ss -ltnp \| grep 8787` (Linux) or `netstat -ano \| findstr :8787` (Windows) |
| `Refusing to start in production without ...` | `.env` missing values, or not loaded | Pass `--env-file=.env`; check Part 3 |
| `Set SENTINEL_PASSWORD or SENTINEL_PASSWORD_HASH ...` | User set without a secret | Fill one of the two |
| Browser keeps asking for the password | Wrong credentials, or a hash generated from a different password | Regenerate the hash and restart |
| `400 Target host "..." is outside the configured allowlist` | Host not covered by `SENTINEL_ALLOWED_TARGETS` | Add the apex domain (or use `*` in development), restart |
| `400 Private, loopback, and link-local targets are blocked` | Scanning a local/private address | Only for local testing: `ALLOW_PRIVATE_TARGETS=true` |
| `403 Explicit authorization is required` | The authorization checkbox was not ticked (API: `authorized: true`) | Tick it; this is intentional |
| `429` when starting a scan | Rate limit (`SENTINEL_SCAN_LIMIT`) or concurrency cap (`MAX_CONCURRENT_SCANS`) | Wait, or raise the limit |
| `Another Sentinel Surface process (pid N) is already using ...` | Two copies share one data directory | Stop the other process |
| Blank page or `Cannot GET /` | `dist/` missing or stale | `npm run build` |
| Fonts look like a default serif/sans | `public/fonts` was not copied (old build) | Rebuild, then restart |
| `502 Bad Gateway` from nginx | App not running, or `HOST`/`PORT` mismatch | `systemctl status sentinel`, check `.env` |
| Scan fails with `connect ECONNREFUSED` | Target is down, or resolves only to IPv6/IPv4 the scanner cannot reach | Check the target from the server with `curl` |
| `Too many redirects` | More than three redirects on the entry URL | Scan the final URL instead |

---

## Security checklist

- [ ] `NODE_ENV=production` and the server starts without warnings.
- [ ] `SENTINEL_PASSWORD_HASH` is set; `SENTINEL_PASSWORD` is empty.
- [ ] `SENTINEL_ALLOWED_TARGETS` lists only hosts you own.
- [ ] `ALLOW_PRIVATE_TARGETS` is not enabled.
- [ ] HTTPS works and `TRUST_PROXY=1` is set (so the app can add HSTS).
- [ ] Port 8787 is not reachable from the internet (only the proxy is).
- [ ] `.env` is `chmod 600` and never committed.
- [ ] `data/` is backed up and not publicly served.
- [ ] You can explain who is allowed to use the dashboard; restrict it by VPN or proxy IP allowlist if in doubt.
