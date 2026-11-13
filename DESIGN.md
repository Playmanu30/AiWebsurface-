# Sentinel Surface

## Brief

An authorization-first web application security reconnaissance dashboard for security leads and developers. The core job is to accept an owned URL, show a legible passive scan pipeline, triage evidence-backed findings, and export a compact remediation report. The UI is connected to a Node/Express scanner that fetches the supplied target and returns observed data; it intentionally avoids exploit execution, brute force, authentication attempts, and payload generation.

## Concept card

- **Idea:** a quiet signal atlas that turns scattered web exposure into a map the team can act on.
- **Metaphor:** a coastal listening station: small signals, plotted clearly, become a useful surface picture.
- **Signature:** the scan pipeline moves from target intake to surface mapping to policy checks to report assembly.
- **Emotion:** alert, measured, trustworthy.
- **Motion verb:** signals settle, then pulse once when they are understood.
- **Screenshot:** the target intake panel with the amber scan line crossing a blue-gray surface map.

## Art direction system

- **Palette:** ground `#0c1015`, ink `#eef2f3`, muted `#8b99a7`, line `rgba(221,231,240,.1)`, signal amber `#e8ad68`, field blue `#7fc6d9`.
- **Type:** Manrope for readable UI and display; DM Mono for evidence, metadata, paths, and numeric signal values.
- **Grid:** responsive 12-column feeling on desktop, reduced to one or two intentional columns on phone. Strong vertical lines are carried by the sidebar, content edge, and scan visual split.
- **Shape:** 6 to 10px corners, thin borders, no soft card shadows except for floating layers.
- **Motion:** short ease-out reveals, small horizontal response on navigation and list rows, one slow radar sweep at rest. Reduced motion removes the theatre while keeping content visible.

## Behavior assumptions

- Scan results come from `server/index.js`: DNS validation with a pinned connection address, bounded HTTP fetches, a shallow same-origin crawl, header/cookie/form inspection, CSP and HSTS evaluation, TLS certificate expiry, `robots.txt` review, fixed web-port checks, and public technology signatures.
- "Validation track" means a safe, controlled confirmation path, not an exploit recipe.
- Report export downloads the completed live result as a JSON evidence package.
- The posture score deducts per finding but caps each category at one High, so repeated low-value gaps do not dominate the grade.
- Private, loopback, and link-local targets are blocked by default. Set `ALLOW_PRIVATE_TARGETS=true` only for intentional local testing.
- Deployments run with Basic authentication, an explicit target allowlist, per-IP rate limits, bounded concurrency, a durable scan history, and an audit log. In production the server refuses to start without credentials and an allowlist.
- TLS terminates at a reverse proxy in front of the Node process; the app binds to `127.0.0.1` by default.

## Run

```bash
npm install
npm run dev
```

The Vite UI is served at `http://localhost:5173` and proxies `/api` to the scanner at `http://127.0.0.1:8787`.
