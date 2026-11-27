# Deploying Argus

The full walkthrough lives in [../DEPLOYMENT.md](../DEPLOYMENT.md); the two files here are the
copy-paste artifacts extracted from it so you do not have to rebuild them by hand.

| File | Copy to | Adjust before use |
| --- | --- | --- |
| `argus.service` | `/etc/systemd/system/argus.service` | `User`, `Group`, `WorkingDirectory`, and the node path in `ExecStart` (`which node`) |
| `nginx-argus.conf` | `/etc/nginx/sites-available/argus` | `argus.example.com` and the certificate paths |

## The short version

1. `npm ci && npm run build` on the server (build output is `dist/`, served by Express).
2. Create `/opt/argus/.env` from `../.env.example`: set `NODE_ENV=production`, `ARGUS_USER`,
   `ARGUS_PASSWORD_HASH` (via `node scripts/hash-password.mjs`), and `ARGUS_ALLOWED_TARGETS`
   to the domains you are authorized to scan. The server refuses to start in production without them.
3. Copy `argus.service` to systemd and start it (`systemctl enable --now argus`).
4. Copy the nginx config, run certbot, and set `TRUST_PROXY=1` in `.env` so rate limits see real
   client IPs through the proxy.

The API stays on `127.0.0.1:8787`; nginx terminates TLS. Never expose the plain-HTTP port publicly.
