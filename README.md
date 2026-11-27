# Argus

Argus is an authorization-first web reconnaissance and vulnerability-analysis toolkit. It uses a real Node/Express scanner behind the dashboard and does not seed findings or pretend to scan a target.

## Documentation

- [DEPLOYMENT.md](DEPLOYMENT.md) — complete beginner walkthrough: local run, build, settings, password hash, systemd, HTTPS, troubleshooting.
- [AGENT.md](AGENT.md) — architecture, invariants, and conventions for contributors and AI agents.

## Run locally

```bash
npm install
npm run dev
```

Open `http://localhost:5173`.

The API runs on `http://127.0.0.1:8787` and the Vite dev server proxies `/api` requests to it. `npm test` runs the server test suite.

## Production deployment

```bash
npm ci
npm run build
node --env-file=.env server/index.js
```

The Express process serves the built dashboard from `dist/` and the API from the same origin.

Required settings (see `.env.example`):

| Variable | Required | Purpose |
| --- | --- | --- |
| `NODE_ENV=production` | yes | Enables the startup checks below |
| `ARGUS_USER` | yes | Basic authentication user for the dashboard and API |
| `ARGUS_PASSWORD` | one of | Plaintext password (`ARGUS_PASSWORD_HASH` is preferred) |
| `ARGUS_PASSWORD_HASH` | one of | scrypt hash, generated with `node scripts/hash-password.mjs` |
| `ARGUS_ALLOWED_TARGETS` | yes | Comma-separated apex domains or suffixes the scanner may touch; use `*` to allow any public live site |
| `HOST` | no | Bind address, default `127.0.0.1` |
| `PORT` | no | Listen port, default `8787` |
| `TRUST_PROXY` | no | Number of trusted proxies, so rate limits see the real client IP |
| `ARGUS_DATA_DIR` | no | Durable history location, default `./data` |
| `ARGUS_AUDIT_LOG` | no | Audit trail file, default `<data dir>/audit.log` |
| `ARGUS_SCAN_LIMIT` | no | Scan starts per IP per 10 minutes, default `10` |
| `ARGUS_API_LIMIT` | no | API requests per IP per minute, default `120` |
| `MAX_CONCURRENT_SCANS` | no | In-flight scans, default `3` |
| `MAX_CRAWL_ROUTES` | no | Crawl budget, default `40` |
| `VULDB_API_KEY` | no | Enables authenticated VulDB advisory lookups |

The server refuses to start in production without credentials and an allowlist. Terminate TLS at a reverse proxy in front of the app and keep `HOST=127.0.0.1` unless the proxy runs in another container.

Store a hash instead of the plaintext password:

```bash
node scripts/hash-password.mjs < secret.txt
# scrypt$<salt>$<key>
```

Set the printed value as `ARGUS_PASSWORD_HASH` and leave `ARGUS_PASSWORD` unset. The hash is verified with scrypt and compared in constant time; successful credentials are cached in memory for five minutes so API polling does not re-run the KDF.

## What a scan does

- Validates the target URL and blocks private, loopback, and link-local addresses by default.
- Resolves DNS once per request and connects to that validated address, so a second DNS answer cannot redirect the fetch into a private network.
- Fetches the target over HTTP or HTTPS with redirect and timeout limits.
- Crawls same-origin pages to bounded depth 2 (default maximum 40 routes) and includes sitemap URLs when available.
- Checks response headers, cookies, public forms, mixed-content references, TLS redirect posture, and public technology signatures.
- Inspects the entry page as well as crawled routes for missing CSRF tokens, cross-origin scripts without SRI, and exposed source maps; a repeated gap across routes is reported once.
- Evaluates an existing Content-Security-Policy for inline/eval allowances, wildcard script sources, and missing `object-src` or `base-uri`, and checks HSTS `max-age` and `includeSubDomains`.
- Reports TLS certificate expiry from the live handshake, `__Host-`/`__Secure-` cookie prefix violations, and sensitive paths named in `robots.txt`.
- Probes a fixed set of common web ports: 80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000, 9443, and 10443.
- Uses public certificate-transparency indexes to discover subdomain names; controlled active mode optionally verifies the first 12 over HTTPS.
- Checks additional page signals including missing `X-Content-Type-Options`, cross-origin scripts without SRI, observable CSRF-token absence on POST forms, and exposed source-map references.
- Returns observed evidence, severity, remediation guidance, route data, service data, and a posture score.
- If a server version is exposed, checks the current public Exploit-DB index for matching metadata and optionally queries VulDB.
- Optional AI layer (set `ARGUS_AI_API_KEY`): evidence-bound triage with context-aware fixes, an executive summary, likely-false-positive flags, and a scan assistant chat. Degrades to a clear "not configured" state with no key.
- Supports a separately confirmed controlled-active mode using only bounded GET, HEAD, and OPTIONS requests against the supplied origin.
- Stores completed scans in `data/history.json` (last 50) and appends scan start, completion, and failure records to the audit log.

The scanner deliberately excludes authentication attempts, brute force, exploit payloads, destructive methods, TRACE execution, and unbounded port scans. Active mode is intended for controlled staging verification and remediation planning, and records every additional request in the result.

## Operational notes

- Completed scan jobs stay in memory for 30 minutes; history is durable and bounded at 50 entries in `data/history.json`.
- The process takes an exclusive lock on the data directory. A second instance against the same directory refuses to start; stale locks from a crashed process are taken over automatically.
- Scan starts are rate limited per IP, and the process rejects work beyond `MAX_CONCURRENT_SCANS`.
- Posture starts at 100 and deducts per finding, capped at one High (18 points) per category, so several missing headers do not outweigh a genuine high-severity gap.
- The API returns JSON for every error path, including malformed bodies and unknown routes.
- Basic authentication compares credentials in constant time. The dashboard sends them automatically after the browser prompt.
- Fonts are served from `public/fonts`; the dashboard makes no third-party requests.

## Live targets

In development the allowlist is optional. Leave `ARGUS_ALLOWED_TARGETS` unset and any public host can be scanned:

```powershell
Remove-Item Env:ARGUS_ALLOWED_TARGETS -ErrorAction SilentlyContinue
npm run dev
```

If your shell already exports an allowlist from the local-testing steps, narrow it to the site you are testing, or use `*`:

```powershell
$env:ARGUS_ALLOWED_TARGETS = "*"      # PowerShell
export ARGUS_ALLOWED_TARGETS='*'      # bash
npm run dev
```

`*` disables the host restriction and logs a warning at startup. The scanner still blocks private, loopback, and link-local addresses unless `ALLOW_PRIVATE_TARGETS=true`, and every scan still requires the authorization confirmation. In production, list the domains you own instead of `*`.

Only scan sites you own or have written permission to test.

## Local targets

To intentionally scan a local development service:

```powershell
$env:ALLOW_PRIVATE_TARGETS = "true"
$env:ARGUS_ALLOWED_TARGETS = "localhost,127.0.0.1,::1"
npm run dev
```

Only enable this for local testing. Never enable it on a deployed instance. IPv6 targets are written as `http://[::1]:port/` and match the `::1` entry.

## Advisory source configuration

Exploit-DB metadata uses the public upstream CSV index and is refreshed in memory every 15 minutes. Override it with `EXPLOITDB_CSV_URL` if your deployment uses a mirror.

VulDB requires a personal API key. Configure it without committing the secret:

```powershell
$env:VULDB_API_KEY = "your-key"
npm run dev
```

Without the key, the UI reports that VulDB is not configured rather than pretending an empty result is a completed lookup. The dashboard only shows advisory metadata and source links; it does not fetch, select, or execute exploit payloads.

## Known limits

- One instance per data directory (enforced by the lock file). Move history to a shared store before scaling horizontally.
- The crawler and checks are heuristic: an absent finding is not a guarantee that a control is absent, and a version match is not proof of exploitability.
- The dashboard does not yet render a login screen; authentication uses the browser's native Basic prompt.
- TLS terminates at a proxy; the Node process itself speaks HTTP.
