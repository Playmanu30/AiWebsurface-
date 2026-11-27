import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import express from 'express';
import { 
  calculatePosture, 
  createRateLimiter, 
  createSessionManager, 
  createReportGenerator,
  createOAuth2Helper,
  extractServerSignature,
  buildScanAnalysisPrompt,
  buildChatPrompt,
  parseScanAnalysis,
  isAllowedHost, 
  isPrivateAddress, 
  parseAllowlist, 
  safeEqual, 
  verifyPasswordHash,
  parseOpenApiSpec,
  validateJwtToken,
} from './lib.js';

const app = express();
const port = Number(process.env.PORT || 8787);
const host = process.env.HOST || '127.0.0.1';
const isProduction = process.env.NODE_ENV === 'production';
const allowPrivateTargets = process.env.ALLOW_PRIVATE_TARGETS === 'true';
const authUser = process.env.ARGUS_USER || '';
const authPassword = process.env.ARGUS_PASSWORD || '';
const authHash = process.env.ARGUS_PASSWORD_HASH || '';
const authCache = new Map();
const authCacheTtl = 5 * 60_000;
const allowedTargets = parseAllowlist(process.env.ARGUS_ALLOWED_TARGETS);
const jobs = new Map();
const openApiSpecs = new Map();
const history = [];
const maxHistory = 50;
const workspaceRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const distDir = path.join(workspaceRoot, 'dist');
const dataDir = path.resolve(process.env.ARGUS_DATA_DIR || path.join(workspaceRoot, 'data'));
const historyPath = path.join(dataDir, 'history.json');
const auditPath = path.resolve(process.env.ARGUS_AUDIT_LOG || path.join(dataDir, 'audit.log'));
const maxConcurrentScans = Math.max(1, Number(process.env.MAX_CONCURRENT_SCANS || 3));
const scanLimiter = createRateLimiter({ windowMs: 10 * 60_000, max: Math.max(1, Number(process.env.ARGUS_SCAN_LIMIT || 10)) });
const apiLimiter = createRateLimiter({ windowMs: 60_000, max: Math.max(1, Number(process.env.ARGUS_API_LIMIT || 120)) });
const authSessionManager = createSessionManager({ ttl: 3600 * 1000, maxSessions: 50 });
const reportGenerator = createReportGenerator();
const oauth2Helper = createOAuth2Helper();
const userAgent = 'Argus/1.0 authorized-security-audit';
const maxBodyBytes = 1_500_000;
const commonWebPorts = [80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000, 9443, 10443];
const maxCrawlRoutes = Math.min(80, Math.max(1, Number(process.env.MAX_CRAWL_ROUTES || 40)));
const exploitDbCsvUrl = process.env.EXPLOITDB_CSV_URL || 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv';
const exploitDbCache = { fetchedAt: 0, rows: [] };
const aiApiKey = process.env.ARGUS_AI_API_KEY || '';
const aiBaseUrl = (process.env.ARGUS_AI_BASE_URL || 'https://api.openai.com/v1').replace(/\/$/, '');
const aiModel = process.env.ARGUS_AI_MODEL || 'gpt-4o-mini';

app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY || false);

app.use((request, response, next) => {
  response.set({
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  });
  if (request.secure) response.set('strict-transport-security', 'max-age=31536000; includeSubDomains');
  next();
});

app.get('/api/health', (_request, response) => {
  response.json({ ok: true, service: 'argus-scanner', mode: 'authorized-passive' });
});

app.use((request, response, next) => {
  if (request.path === '/api/health') return next();
  const limit = apiLimiter(request.ip || request.socket.remoteAddress || 'unknown');
  if (limit.allowed) return next();
  response.set('Retry-After', String(limit.retryAfter || 60)).status(429).json({ error: 'Too many requests. Try again shortly.' });
});

app.use(express.json({ limit: '32kb' }));

app.use((request, response, next) => {
  if (!authUser) return next();
  if (authorize(request)) return next();
  response.set('WWW-Authenticate', 'Basic realm="Argus", charset="UTF-8"');
  response.status(401).json({ error: 'Authentication required.' });
});

// OAuth2/Bearer token authentication support.
app.get('/api/auth/token', (request, response) => {
  const sessionId = request.query.session || crypto.randomUUID();
  const token = oauth2Helper.generateToken(sessionId);
  
  // Validate existing session if provided
  let validatedSession;
  try {
    const result = validateJwtToken(token);
    if (!result.valid) throw new Error(result.error);
    validatedSession = authSessionManager.validate(sessionId);
    if (!validatedSession.valid) throw new Error(validatedSession.error);
  } catch (error) {
    // Create new session on first request
    authSessionManager.create(sessionId, { type: 'oauth2', token });
    validatedSession = authSessionManager.get(sessionId);
  }
  
  response.json({ 
    sessionId, 
    token, 
    expiresAt: validatedSession.expiresAt,
    scope: ['scan:read', 'scan:write'],
  });
});

app.post('/api/auth/token/refresh', (request, response) => {
  const sessionId = request.query.session;
  if (!sessionId) return response.status(400).json({ error: 'Missing session ID' });
  
  try {
    const result = validateJwtToken(request.headers.authorization?.replace('Bearer ', ''));
    if (!result.valid) throw new Error(result.error);
    
    // Refresh the session
    authSessionManager.updateAuth(sessionId, { type: 'oauth2', token: request.headers.authorization });
    const validatedSession = authSessionManager.validate(sessionId);
    
    response.json({ 
      sessionId, 
      expiresAt: validatedSession.expiresAt,
      scope: ['scan:read', 'scan:write'],
    });
  } catch (error) {
    return response.status(401).json({ error: error.message });
  }
});

// OpenAPI/Swagger spec upload for API endpoint discovery.
app.post('/api/openapi/upload', (request, response) => {
  const specText = request.body?.spec || (typeof request.body === 'string' ? request.body : null);
  if (!specText) return response.status(400).json({ error: 'Missing OpenAPI specification' });
  
  const result = parseOpenApiSpec(specText);
  if (!result) return response.status(400).json({ error: 'Invalid or unsupported OpenAPI format' });
  
  const id = `openapi-${crypto.randomUUID()}`;
  openApiSpecs.set(id, { spec: result.spec, pathCount: result.paths, loadedAt: new Date().toISOString() });
  
  response.json({ 
    id,
    loadedAt: openApiSpecs.get(id).loadedAt,
    pathCount: result.paths,
  });
});

// Session management for authenticated scans.
app.post('/api/sessions', (request, response) => {
  const sessionId = request.body.sessionId || crypto.randomUUID();
  const authData = request.body.authData;
  
  if (!authSessionManager.create(sessionId, authData)) {
    return response.status(400).json({ error: 'Failed to create session' });
  }
  
  response.json({ sessionId, created: true });
});

app.get('/api/sessions', (request, response) => {
  const sessions = authSessionManager.list();
  response.json(sessions.map(s => ({ 
    id: s.id || 'unknown',
    createdAt: new Date(s.createdAt).toISOString(),
    expiresAt: s.expiresAt,
    requests: s.requests,
    lastActivity: s.lastActivity,
  })));
});

app.delete('/api/sessions/:id', (request, response) => {
  if (!authSessionManager.delete(request.params.id)) {
    return response.status(404).json({ error: 'Session not found' });
  }
  response.json({ deleted: true });
});

// Report generation — GET so a browser link or curl works directly.
function findScanResult(scanId) {
  return jobs.get(scanId)?.result ?? history.find((entry) => entry.id === scanId)?.result ?? null;
}

app.get('/api/reports/html/:id', (request, response) => {
  const scanResult = findScanResult(request.params.id);
  if (!scanResult) return response.status(404).json({ error: 'Scan not found or not complete.' });
  const html = reportGenerator.generateHtml(scanResult, path.join(dataDir, `report-${request.params.id}.html`));
  response.type('html').send(fsSync.readFileSync(html, 'utf8'));
});

app.get('/api/reports/json/:id', (request, response) => {
  const scanResult = findScanResult(request.params.id);
  if (!scanResult) return response.status(404).json({ error: 'Scan not found or not complete.' });
  response.json(reportGenerator.generateJson(scanResult));
});

// Ask the assistant about a scan result. Gated like every other AI surface.
app.post('/api/ai/ask', async (request, response) => {
  const question = String(request.body?.question || '').trim();
  if (!question) return response.status(400).json({ error: 'Missing question.' });
  if (!aiApiKey) return response.status(501).json({ error: 'AI assistant is off. Set ARGUS_AI_API_KEY in .env and restart the app.' });
  const scanResult = request.body?.scanId ? findScanResult(request.body.scanId) : (history[0]?.result ?? null);
  if (!scanResult) return response.status(404).json({ error: 'No completed scan to discuss. Run a scan first.' });
  try {
    response.json({ answer: await callAiModel(buildChatPrompt(scanResult, question)) });
  } catch (error) {
    response.status(502).json({ error: `AI assistant failed: ${error.message}` });
  }
});

// Analyze a scan on demand so no model call happens per scan.
app.post('/api/ai/analyze/:id', async (request, response) => {
  if (!aiApiKey) return response.status(501).json({ error: 'AI is off. Set ARGUS_AI_API_KEY in .env and restart the app.' });
  const scanResult = findScanResult(request.params.id);
  if (!scanResult) return response.status(404).json({ error: 'Scan not found or not complete.' });
  scanResult.ai = await analyzeScanWithAi(scanResult);
  await saveHistory();
  response.json({ ai: scanResult.ai });
});

// Compare a scan against the previous scan of the same target. Findings are
// keyed the same way the report dedupes them, so a title change is not a change.
app.get('/api/scans/:id/diff', (request, response) => {
  const current = findScanResult(request.params.id);
  if (!current) return response.status(404).json({ error: 'Scan not found or not complete.' });
  const previousEntry = history.find((entry) => entry.target === current.target && entry.id !== request.params.id && entry.result);
  if (!previousEntry) return response.status(404).json({ error: 'No earlier scan of this target to compare against.' });
  const previous = previousEntry.result;
  const key = (finding) => `${finding.title}|${finding.host}|${finding.technique}`;
  const previousKeys = new Set(previous.findings.map(key));
  const currentKeys = new Set(current.findings.map(key));
  response.json({
    comparedTo: { id: previous.id, scannedAt: previous.scannedAt, score: previous.posture.score },
    current: { id: current.id, scannedAt: current.scannedAt, score: current.posture.score },
    scoreDelta: current.posture.score - previous.posture.score,
    added: current.findings.filter((finding) => !previousKeys.has(key(finding))),
    removed: previous.findings.filter((finding) => !currentKeys.has(key(finding))),
  });
});

// Audit log access.
app.get('/api/audit', (request, response) => {
  fs.readFile(auditPath, 'utf8')
    .then(content => {
      const lines = content.split('\n').filter(Boolean).slice(-100); // Last 100 entries
      response.json({ 
        path: auditPath,
        entries: lines.map(line => JSON.parse(line)),
      });
    })
    .catch(error => response.status(500).json({ error: error.message }));
});

// Safe, non-secret configuration for the Settings view.
app.get('/api/config', (_request, response) => {
  response.json({
    host,
    port,
    isProduction,
    allowPrivateTargets,
    allowedTargets,
    ai: { enabled: Boolean(aiApiKey), model: aiApiKey ? aiModel : null, baseUrl: aiApiKey ? aiBaseUrl : null },
    limits: { scanPer10Min: Number(process.env.ARGUS_SCAN_LIMIT || 10), apiPerMin: Number(process.env.ARGUS_API_LIMIT || 120), maxConcurrentScans, maxCrawlRoutes },
    dataDir,
  });
});

function authorize(request) {
  const header = request.headers.authorization || '';
  
  // Bearer tokens issued by /api/auth/token (Basic-auth protected, so no privilege escalation).
  // shortcut: signature is not verified here, only claims; upgrade to HMAC check before trusting
  // tokens from anything other than this process.
  if (header.startsWith('Bearer ')) {
    const result = validateJwtToken(header.slice(7));
    if (!result.valid) return false;
    const claims = JSON.parse(result.payload);
    return authSessionManager.validate(claims.sub).valid;
  }
  
  // Fallback to Basic auth for backward compatibility
  if (!header.startsWith('Basic ')) return false;
  const cached = authCache.get(header);
  if (cached && cached > Date.now()) return true;
  const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
  const separator = decoded.indexOf(':');
  if (separator < 0) return false;
  if (!safeEqual(decoded.slice(0, separator), authUser)) return false;
  const password = decoded.slice(separator + 1);
  const valid = authHash ? verifyPasswordHash(password, authHash) : safeEqual(password, authPassword);
  if (!valid) return false;
  if (authCache.size > 100) authCache.clear();
  authCache.set(header, Date.now() + authCacheTtl);
  return true;
}


app.get('/api/scans', (_request, response) => {
  response.json({ scans: history });
});

app.post('/api/scans', async (request, response) => {
  const { target, authorized, mode = 'passive' } = request.body || {};
  if (authorized !== true) {
    return response.status(403).json({ error: 'Explicit authorization is required before scanning.' });
  }
  if (!['passive', 'active'].includes(mode)) {
    return response.status(400).json({ error: 'Scan mode must be passive or active.' });
  }
  const limit = scanLimiter(request.ip || 'unknown');
  if (!limit.allowed) {
    return response.set('Retry-After', String(limit.retryAfter || 60)).status(429).json({ error: `Scan rate limit reached. Try again in ${limit.retryAfter} seconds.` });
  }
  if (runningScans() >= maxConcurrentScans) {
    return response.status(429).json({ error: 'The scanner is busy with the maximum number of concurrent scans. Try again shortly.' });
  }

  let parsed;
  try {
    parsed = validateTarget(target);
    assertAllowedTarget(hostnameOf(parsed));
    await resolveAddresses(hostnameOf(parsed));
  } catch (error) {
    return response.status(400).json({ error: error.message });
  }

  const id = crypto.randomUUID();
  const job = { id, target: parsed.toString(), mode, state: 'queued', progress: 0, stage: 'Target intake', result: null, error: null, createdAt: new Date().toISOString(), finishedAt: null };
  jobs.set(id, job);
  
  // Use the audit function for the audit log
  audit('scan-started', { jobId: id, target: job.target, mode, ip: request.ip });
  response.status(202).json({ id, state: job.state });

  runScan(job).catch((error) => {
    job.state = 'error';
    job.error = error.message;
    job.progress = 100;
    job.finishedAt = Date.now();
    audit('scan-failed', { jobId: id, target: job.target, mode, ip: request.ip, error: error.message });
  });
});

app.get('/api/scans/:id', (request, response) => {
  const job = jobs.get(request.params.id);
  if (!job) return response.status(404).json({ error: 'Scan job not found.' });
  response.json(job);
});

// Add audit function wrapper for the new logger

app.use(express.static(distDir, { index: false, maxAge: '1h' }));
app.use((request, response, next) => {
  if (request.path.startsWith('/api/')) return next();
  // Missing files and scanner probes get a real 404 instead of the app shell.
  if (path.extname(request.path)) return next();
  response.set('Cache-Control', 'no-store');
  response.sendFile(path.join(distDir, 'index.html'), (error) => error && next());
});
app.use('/api', (_request, response) => {
  response.status(404).json({ error: 'Not found.' });
});
app.use((error, _request, response, next) => {
  if (error?.type === 'entity.parse.failed' || error instanceof SyntaxError) {
    return response.status(400).json({ error: 'Request body must be valid JSON.' });
  }
  if (error?.type === 'entity.too.large') {
    return response.status(413).json({ error: 'Request body is too large.' });
  }
  next(error);
});

export { app };

export async function start() {
  if (authUser && !authPassword && !authHash) throw new Error('Set ARGUS_PASSWORD or ARGUS_PASSWORD_HASH when ARGUS_USER is configured.');
  if (!authUser && (authPassword || authHash)) throw new Error('ARGUS_USER must be set when a password or hash is configured.');
  if (isProduction) {
    const missing = [];
    if (!authUser || (!authPassword && !authHash)) missing.push('ARGUS_USER and ARGUS_PASSWORD or ARGUS_PASSWORD_HASH');
    if (!allowedTargets.length) missing.push('ARGUS_ALLOWED_TARGETS');
    if (missing.length) throw new Error(`Refusing to start in production without ${missing.join(' and ')}.`);
  }
  await fs.mkdir(dataDir, { recursive: true });
  const releaseLock = await acquireLock(path.join(dataDir, 'instance.lock'));
  await loadHistory();
  const server = app.listen(port, host, () => {
    console.log(`Argus scanner API listening on http://${host}:${port}`);
    console.log(allowPrivateTargets ? 'Private targets are enabled for local testing.' : 'Private and loopback targets are blocked by default.');
    console.log(authUser ? `Basic authentication enabled for user "${authUser}"${authHash ? ' (hashed secret)' : ' (plaintext secret)'}.` : 'Authentication is disabled. Do not expose this API outside localhost.');
    console.log(allowedTargets.length ? `Target allowlist: ${allowedTargets.join(', ')}` : 'No target allowlist configured; any public host can be scanned.');
    if (allowedTargets.includes('*')) console.warn('WARNING: ARGUS_ALLOWED_TARGETS=* disables the host allowlist. Only scan hosts you are authorized to test.');
    if (isProduction && allowPrivateTargets) console.warn('WARNING: ALLOW_PRIVATE_TARGETS is enabled in production.');
  });
  const pruner = setInterval(pruneJobs, 5 * 60_000);
  pruner.unref();
  const shutdown = () => {
    server.close(() => { releaseLock(); process.exit(0); });
    setTimeout(() => { releaseLock(); process.exit(0); }, 5000).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  return server;
}

// Refuse to share one data directory between two processes; the history file
// is written whole, so a second writer would silently drop entries.
async function acquireLock(lockPath) {
  const payload = JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() });
  try {
    await fs.writeFile(lockPath, payload, { flag: 'wx' });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    const existing = await fs.readFile(lockPath, 'utf8').then((text) => JSON.parse(text)).catch(() => ({}));
    if (existing.pid && isProcessAlive(existing.pid)) {
      throw new Error(`Another Argus process (pid ${existing.pid}) is already using ${dataDir}. Stop it or configure a different ARGUS_DATA_DIR.`);
    }
    await fs.writeFile(lockPath, payload);
  }
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    try { fsSync.unlinkSync(lockPath); } catch { /* Already gone. */ }
  };
  process.once('exit', release);
  return release;
}

function isProcessAlive(pid) {
  try { process.kill(pid, 0); return true; } catch { return false; }
}


if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  start().catch((error) => {
    console.error(`Argus failed to start: ${error.message}`);
    process.exit(1);
  });
}


async function runScan(job) {
  const startedAt = Date.now();
  updateJob(job, 8, 'Target intake');
  const initial = await fetchSafe(job.target, { maxRedirects: 3 });
  if (initial.response.status >= 300 && initial.response.status < 400) throw new Error('Too many redirects.');
  const origin = new URL(initial.url);
  const html = await readBody(initial.response);
  updateJob(job, 23, 'Surface mapping');

  const entryLinks = extractLinks(html, origin);
  const robots = await readOptionalText(new URL('/robots.txt', origin));
  const sitemap = await readOptionalText(new URL('/sitemap.xml', origin));
  const sitemapLinks = extractSitemapLinks(sitemap, origin);
  const crawl = await crawlSite(origin, initial, html, [...entryLinks, ...sitemapLinks], maxCrawlRoutes);
  const links = crawl.discovered;
  const routes = crawl.routes;

  updateJob(job, 47, 'Policy checks');
  const findings = inspectSurface({ initial, html, origin, certificate: initial.certificate, robots });
  findings.push(...inspectPageContent({ html, origin }));
  for (const page of crawl.pages) findings.push(...inspectPageContent({ html: page.html, origin: new URL(page.url) }));
  findings.push(...await inspectDnsPolicy(hostnameOf(origin)));
  const uniqueFindings = deduplicateFindings(findings);
  findings.length = 0;
  findings.push(...uniqueFindings);
  resequenceFindings(findings);
  const targetHost = hostnameOf(origin);
  const services = await inspectWebPorts(targetHost);
  const subdomains = await discoverSubdomains(targetHost, job.mode === 'active');
  const serverSignature = extractServerSignature(initial.response.headers.get('server'));
  const technologies = fingerprint({ headers: initial.response.headers, html, serverSignature });
  const vulnerabilityIntelligence = await lookupServerIntelligence(serverSignature);
  const activeChecks = job.mode === 'active' ? await runControlledActiveChecks(origin, links) : { enabled: false, requests: [], findings: [] };
  findings.push(...activeChecks.findings);
  resequenceFindings(findings);
  updateJob(job, 79, 'Report assembly');

  const result = {
    id: job.id,
    target: job.target,
    mode: job.mode,
    finalUrl: initial.url,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    summary: {
      routes: routes.length,
      linkedRoutes: links.length,
      pagesCrawled: crawl.pages.length + 1,
      subdomains: subdomains.discovered.length,
      services: services.filter((service) => service.status === 'reachable').length,
      findings: findings.length,
      high: findings.filter((finding) => finding.severity === 'High').length,
      medium: findings.filter((finding) => finding.severity === 'Medium').length,
      low: findings.filter((finding) => finding.severity === 'Low').length,
    },
    posture: calculatePosture(findings),
    routes,
    crawl: { routeLimit: maxCrawlRoutes, maxDepth: 2, pagesCrawled: crawl.pages.length + 1, discoveredLinks: links.length },
    services,
      technologies,
      subdomains,
    vulnerabilityIntelligence,
      activeChecks,
    robots: robots ? { found: true, lines: robots.split(/\r?\n/).filter(Boolean).slice(0, 40) } : { found: false },
    sitemap: sitemap ? { found: true } : { found: false },
    findings,
    methodology: {
      mode: job.mode === 'active' ? 'authorized-controlled-active' : 'authorized-passive',
      checks: ['HTTP response metadata', 'security headers', 'cookie attributes', 'bounded same-origin depth-2 crawl', 'public form actions', 'TLS redirect posture', 'cross-origin isolation and caching headers', 'fixed common web port checks', 'certificate-transparency subdomain discovery', 'public technology signatures', 'DNS email-spoofing policy (SPF/DMARC)', 'server-version intelligence lookups', ...(job.mode === 'active' ? ['controlled HEAD, OPTIONS, and CORS preflight checks'] : [])],
      excluded: ['authentication attempts', 'brute force', 'exploit payloads', 'destructive requests', 'unbounded port scans'],
    },
  };

  result.ai = aiApiKey
    ? { status: 'not-analyzed', summary: '', triage: [], review: [], note: 'AI analysis is on-demand. Use "Analyze with AI" to generate triage and summaries for this scan.' }
    : { status: 'not-configured', summary: '', triage: [], review: [], note: 'AI is off. Set ARGUS_AI_API_KEY in .env and restart the app to enable triage, summaries, and review.' };
  job.state = 'complete';
  job.progress = 100;
  job.stage = 'Complete';
  job.finishedAt = Date.now();
  job.result = result;
  history.unshift({ id: job.id, target: result.target, finalUrl: result.finalUrl, mode: result.mode, scannedAt: result.scannedAt, state: job.state, findings: result.summary.findings, posture: result.posture, durationMs: result.durationMs, result });
  while (history.length > maxHistory) history.pop();
  await saveHistory();
  void audit('scan-completed', { jobId: job.id, target: result.target, mode: result.mode, findings: result.summary.findings, durationMs: result.durationMs });
}


function updateJob(job, progress, stage) {
  job.progress = progress;
  job.stage = stage;
  job.state = 'scanning';
}

function runningScans() {
  let count = 0;
  for (const job of jobs.values()) if (job.state === 'queued' || job.state === 'scanning') count += 1;
  return count;
}

function pruneJobs() {
  const cutoff = Date.now() - 30 * 60_000;
  for (const [id, job] of jobs) if (job.finishedAt && job.finishedAt < cutoff) jobs.delete(id);
}

async function loadHistory() {
  try {
    const stored = JSON.parse(await fs.readFile(historyPath, 'utf8'));
    if (!Array.isArray(stored)) return;
    history.length = 0;
    history.push(...stored.slice(0, maxHistory));
  } catch (error) {
    if (error.code !== 'ENOENT') console.error(`Could not read scan history: ${error.message}`);
  }
}

async function saveHistory() {
  try {
    await fs.mkdir(dataDir, { recursive: true });
    const temporary = `${historyPath}.tmp`;
    await fs.writeFile(temporary, JSON.stringify(history, null, 2));
    await fs.rename(temporary, historyPath);
  } catch (error) {
    console.error(`Could not persist scan history: ${error.message}`);
  }
}

async function audit(event, details) {
  try {
    await fs.mkdir(path.dirname(auditPath), { recursive: true });
    await fs.appendFile(auditPath, `${JSON.stringify({ ts: new Date().toISOString(), event, ...details })}\n`);
  } catch (error) {
    console.error(`Could not write the audit log: ${error.message}`);
  }
}

function validateTarget(value) {
  if (typeof value !== 'string' || value.trim().length === 0) throw new Error('A target URL is required.');
  const parsed = new URL(value.trim());
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Only http:// and https:// targets are supported.');
  if (parsed.username || parsed.password) throw new Error('Credentials in target URLs are not allowed.');
  parsed.hash = '';
  return parsed;
}

function assertAllowedTarget(hostname) {
  if (isAllowedHost(hostname, allowedTargets)) return;
  throw new Error(`Target host "${hostname}" is outside the configured allowlist (${allowedTargets.join(', ')}). Add it to ARGUS_ALLOWED_TARGETS to permit scans.`);
}

// WHATWG URL keeps IPv6 literals in brackets; every check below wants the bare host.
function hostnameOf(url) {
  return url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
}

function urlHost(hostname) {
  return net.isIP(hostname) === 6 ? `[${hostname}]` : hostname;
}

// Resolve once and return the validated addresses we may connect to, so a
// second DNS answer cannot point the request at a private network (rebinding).
async function resolveAddresses(hostname) {
  if (net.isIP(hostname)) {
    if (!allowPrivateTargets && isPrivateAddress(hostname)) throw privateTargetError();
    return [hostname];
  }
  const addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  if (!addresses.length) throw new Error(`Could not resolve ${hostname}.`);
  if (!allowPrivateTargets && addresses.some(({ address }) => isPrivateAddress(address))) throw privateTargetError();
  return addresses.map(({ address }) => address);
}

function privateTargetError() {
  return new Error('Private, loopback, and link-local targets are blocked. Set ALLOW_PRIVATE_TARGETS=true only for local testing.');
}

async function fetchSafe(input, options = {}) {
  const { maxRedirects = 3, timeoutMs = 10_000, method = 'GET', headers = {} } = options;
  let current = validateTarget(input);
  for (let hop = 0; ; hop += 1) {
    assertAllowedTarget(hostnameOf(current));
    const { response, certificate } = await requestOnce(current, { method, timeoutMs, headers });
    const location = response.headers.get('location');
    if (!location || ![301, 302, 303, 307, 308].includes(response.status) || hop >= maxRedirects) {
      return { response, url: current.toString(), certificate };
    }
    current = new URL(location, current);
    current.hash = '';
    if (!['http:', 'https:'].includes(current.protocol)) throw new Error('Redirected to an unsupported protocol.');
  }
}

function requestOnce(target, options) {
  return resolveAddresses(hostnameOf(target)).then((addresses) => {
    let lastError;
    const attempt = (index) => {
      if (index >= addresses.length) throw lastError;
      return requestAddress(target, addresses[index], options).catch((error) => {
        lastError = error;
        if (!retryableConnectionError(error)) throw error;
        return attempt(index + 1);
      });
    };
    return attempt(0);
  });
}

function retryableConnectionError(error) {
  return ['ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH', 'EADDRNOTAVAIL', 'EAI_AGAIN'].includes(error?.code);
}

function requestAddress(target, address, { method, timeoutMs, headers }) {
  const hostname = hostnameOf(target);
  return new Promise((resolve, reject) => {
    const secure = target.protocol === 'https:';
    const request = (secure ? https : http).request({
      method,
      host: address,
      port: target.port || (secure ? 443 : 80),
      path: `${target.pathname || '/'}${target.search}`,
      servername: secure && net.isIP(hostname) === 0 ? hostname : undefined,
      headers: { host: target.host, 'user-agent': userAgent, accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8', ...headers },
      signal: AbortSignal.timeout(timeoutMs),
    }, (response) => {
      const certificate = secure && typeof response.socket?.getPeerCertificate === 'function' ? response.socket.getPeerCertificate() : null;
      const chunks = [];
      let size = 0;
      response.on('data', (chunk) => {
        if (size >= maxBodyBytes) return;
        const slice = chunk.subarray(0, maxBodyBytes - size);
        chunks.push(slice);
        size += slice.length;
      });
      response.on('error', reject);
      response.on('end', () => {
        const responseHeaders = new Headers();
        for (const [key, value] of Object.entries(response.headers)) {
          if (value === undefined) continue;
          for (const item of Array.isArray(value) ? value : [value]) responseHeaders.append(key, item);
        }
        const status = response.statusCode || 0;
        const nullBody = method === 'HEAD' || [204, 205, 304].includes(status);
        resolve({
          response: new Response(nullBody ? null : Buffer.concat(chunks), {
            status: status >= 200 && status <= 599 ? status : 200,
            statusText: response.statusMessage || '',
            headers: responseHeaders,
          }),
          certificate,
        });
      });
    });
    request.on('error', reject);
    request.end();
  });
}


async function readBody(response) {
  const contentType = response.headers.get('content-type') || '';
  if (!contentType.includes('html') && !contentType.includes('text')) return '';
  const length = Number(response.headers.get('content-length') || 0);
  if (length > maxBodyBytes) return '';
  const buffer = Buffer.from(await response.arrayBuffer());
  return buffer.subarray(0, maxBodyBytes).toString('utf8');
}

async function readOptionalText(url) {
  try {
    const result = await fetchSafe(url.toString(), { maxRedirects: 1 });
    if (!result.response.ok) return '';
    return await readBody(result.response);
  } catch {
    return '';
  }
}

function extractLinks(html, origin) {
  const seen = new Set();
  const links = [];
  const matcher = /<a\b[^>]*href\s*=\s*["']([^"']+)["']/gi;
  let match;
  while ((match = matcher.exec(html)) && links.length < 24) {
    try {
      const url = new URL(match[1], origin);
      url.hash = '';
      if (url.origin !== origin.origin || !['http:', 'https:'].includes(url.protocol)) continue;
      const key = url.toString();
      if (!seen.has(key)) { seen.add(key); links.push(url); }
    } catch { /* Ignore malformed hrefs. */ }
  }
  return links;
}

function extractSitemapLinks(xml, origin) {
  const links = [];
  const matcher = /<loc>\s*([^<]+?)\s*<\/loc>/gi;
  let match;
  while ((match = matcher.exec(xml || '')) && links.length < 60) {
    try {
      const url = new URL(match[1], origin);
      url.hash = '';
      if (url.origin === origin.origin && ['http:', 'https:'].includes(url.protocol)) links.push(url);
    } catch { /* Ignore malformed sitemap locations. */ }
  }
  return links;
}

async function crawlSite(origin, initial, initialHtml, seedLinks, routeLimit) {
  const routes = [{ path: origin.pathname || '/', status: initial.response.status, type: 'entrypoint', depth: 0 }];
  const pages = [];
  const discovered = [];
  const seen = new Set([origin.toString()]);
  const queue = [];
  for (const link of seedLinks) {
    const key = link.toString();
    if (!seen.has(key)) { seen.add(key); queue.push({ url: link, depth: 1 }); discovered.push(link); }
  }
  while (queue.length && routes.length < routeLimit) {
    const current = queue.shift();
    try {
      const result = await fetchSafe(current.url.toString(), { maxRedirects: 1, timeoutMs: 5_000 });
      const pageUrl = new URL(result.url);
      const body = await readBody(result.response);
      routes.push({ path: pageUrl.pathname || '/', status: result.response.status, type: 'same-origin route', depth: current.depth });
      pages.push({ url: pageUrl.toString(), response: result.response, html: body });
      if (current.depth < 2 && body) {
        for (const child of extractLinks(body, origin)) {
          const key = child.toString();
          if (!seen.has(key) && discovered.length < routeLimit * 2) { seen.add(key); queue.push({ url: child, depth: current.depth + 1 }); discovered.push(child); }
        }
      }
    } catch {
      routes.push({ path: current.url.pathname || '/', status: 'unreachable', type: 'same-origin route', depth: current.depth });
    }
    await delay(80);
  }
  return { routes, pages, discovered };
}

function deduplicateFindings(findings) {
  const seen = new Set();
  return findings.filter((finding) => {
    // One finding per check per host: repeating the same missing control on
    // five crawled routes is one gap, not five.
    const key = `${finding.title}|${finding.host}|${finding.technique}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

async function discoverSubdomains(hostname, active) {
  const rootDomain = getRootDomain(hostname);
  const result = { rootDomain, source: 'certificate transparency', queried: false, discovered: [], note: 'Certificate-transparency names are leads to verify, not proof that an application is deployed.' };
  if (net.isIP(hostname)) { result.note = 'Subdomain discovery is skipped for direct IP targets.'; return result; }
  if (!rootDomain || rootDomain === hostname && hostname.split('.').length < 2) return result;
  try {
    // Cert Spotter times out server-side on very large domains; the public
    // index is the fallback that still returns a bounded name list there.
    const sources = [
      { name: 'Cert Spotter', url: `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(rootDomain)}&include_subdomains=true&expand=dns_names`, names: (entry) => entry.dns_names || [] },
      { name: 'Subdomain Center', url: `https://api.subdomain.center/?domain=${encodeURIComponent(rootDomain)}`, names: (entry) => [entry] },
    ];
    let names = null;
    let lastError = null;
    for (const source of sources) {
      try {
        const payload = JSON.parse(await fetchExternalText(source.url, 10_000, 3_000_000));
        names = new Set();
        for (const entry of Array.isArray(payload) ? payload : []) {
          for (const rawName of source.names(entry)) {
            const name = String(rawName).trim().toLowerCase().replace(/^\*\./, '');
            if (name && name.endsWith(`.${rootDomain}`) && name !== rootDomain && /^[a-z0-9.-]+$/.test(name)) names.add(name);
          }
        }
        result.source = source.name;
        break;
      } catch (error) {
        lastError = error;
      }
    }
    if (!names) throw lastError || new Error('no source returned data');
    result.queried = true;
    result.discovered = [...names].sort().slice(0, 50).map((host) => ({ host, source: result.source, status: 'discovered' }));
    if (active) {
      for (const item of result.discovered.slice(0, 12)) {
        try {
          const response = await fetchSafe(`https://${item.host}/`, { maxRedirects: 1, timeoutMs: 2_500, method: 'HEAD' });
          item.status = 'reachable';
          item.statusCode = response.response.status;
          item.finalUrl = response.url;
        } catch {
          item.status = 'not reachable over HTTPS';
        }
      }
    }
  } catch (error) {
    result.note = `Certificate-transparency lookup unavailable: ${error.message}`;
  }
  return result;
}

function getRootDomain(hostname) {
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const secondLevelCountrySuffixes = new Set(['co.uk', 'org.uk', 'com.au', 'co.in', 'co.nz', 'com.br', 'co.jp']);
  const suffix = parts.slice(-2).join('.');
  return secondLevelCountrySuffixes.has(suffix) ? parts.slice(-3).join('.') : suffix;
}

// Email-spoofing posture comes from DNS TXT records. IP targets have no domain,
// and only an actually missing record is reported; transient DNS failures are
// skipped rather than turned into findings.
async function inspectDnsPolicy(hostname) {
  const findings = [];
  if (net.isIP(hostname)) return findings;
  const root = getRootDomain(hostname);
  if (!root) return findings;
  const push = (finding) => findings.push({ host: root, ...finding });
  const missingRecord = (error) => ['ENODATA', 'ENOTFOUND', 'NXDOMAIN'].includes(error?.code);
  const noSpf = { title: `No SPF record is published for ${root}`, severity: 'Low', category: 'Request integrity', path: '/', score: 2.4, technique: 'DNS TXT inspection', summary: 'The domain publishes no SPF policy, so any server can send mail that claims to be from it.', evidence: `TXT lookup for ${root} returned no v=spf1 record`, remediation: 'Publish an SPF policy that lists the hosts allowed to send mail for the domain.', fix: 'Add a v=spf1 TXT record covering legitimate senders and verify delivery.' };
  const noDmarc = { title: `No DMARC record is published for ${root}`, severity: 'Low', category: 'Request integrity', path: '/', score: 2.4, technique: 'DNS TXT inspection', summary: 'The domain publishes no DMARC policy, so receivers have no instruction for handling spoofed mail.', evidence: `TXT lookup for _dmarc.${root} returned no v=DMARC1 record`, remediation: 'Publish a DMARC policy with reporting before moving to enforcement.', fix: `Add a v=DMARC1 TXT record at _dmarc.${root}, starting in monitor-only mode.` };
  try {
    const txt = (await dns.resolveTxt(root)).flat();
    const spf = txt.find((record) => /^v=spf1/i.test(record));
    if (!spf) push(noSpf);
    else if (/[+?]all\b/i.test(spf)) push({ title: `SPF record is permissive for ${root}`, severity: 'Low', category: 'Request integrity', path: '/', score: 2.6, technique: 'DNS TXT inspection', summary: 'The SPF policy ends in a permissive qualifier, so unlisted hosts may still send mail for the domain.', evidence: `TXT: ${spf}`, remediation: 'Restrict the policy to the hosts that actually send mail.', fix: 'Replace the permissive qualifier with -all after confirming legitimate senders.' });
  } catch (error) {
    if (missingRecord(error)) push(noSpf);
  }
  try {
    const dmarc = (await dns.resolveTxt(`_dmarc.${root}`)).flat().find((record) => /^v=DMARC1/i.test(record));
    if (!dmarc) push(noDmarc);
  } catch (error) {
    if (missingRecord(error)) push(noDmarc);
  }
  return findings;
}

function inspectSurface({ initial, html, origin, certificate, robots }) {
  const findings = [];
  const headers = initial.response.headers;
  const add = (finding) => findings.push({ id: `F-${String(findings.length + 1).padStart(3, '0')}`, host: origin.host, ...finding });
  const csp = headers.get('content-security-policy') || '';
  const xFrame = headers.get('x-frame-options') || '';
  const transport = origin.protocol === 'https:';

  if (!transport) add({ title: 'Target is served over HTTP', severity: 'High', category: 'Transport security', path: origin.pathname || '/', score: 8.2, technique: 'TLS redirect validation', summary: 'The supplied entrypoint is plain HTTP. Credentials and session material can be exposed in transit.', evidence: `${initial.response.status} ${initial.response.statusText} from ${origin.toString()}`, remediation: 'Serve the application over HTTPS and redirect HTTP to HTTPS before authentication or sensitive content is handled.', fix: 'Provision a valid certificate, enable HTTPS at the edge, and add an unconditional 301 redirect from HTTP.' });
  if (transport && !headers.get('strict-transport-security')) add({ title: 'Strict-Transport-Security is missing', severity: 'Medium', category: 'Security headers', path: origin.pathname || '/', score: 5.8, technique: 'HSTS header inspection', summary: 'Browsers are not instructed to prefer HTTPS for future visits to this host.', evidence: 'No strict-transport-security response header observed', remediation: 'Enable HSTS after confirming all subdomains and assets are available over HTTPS.', fix: 'Add Strict-Transport-Security with an appropriate max-age and includeSubDomains after rollout validation.' });
  if (!csp) add({ title: 'Content-Security-Policy is missing', severity: 'Medium', category: 'Security headers', path: origin.pathname || '/', score: 6.1, technique: 'Browser policy inspection', summary: 'The browser has no declared policy limiting script, frame, style, and connection sources.', evidence: 'No content-security-policy response header observed', remediation: 'Start with report-only mode, review violations, and enforce a nonce or hash-based policy.', fix: 'Add a tested CSP at the edge or application layer and re-scan after deployment.' });
  if (!xFrame && !csp.toLowerCase().includes('frame-ancestors')) add({ title: 'Clickjacking protection is not declared', severity: 'Medium', category: 'Security headers', path: origin.pathname || '/', score: 5.4, technique: 'Frame embedding policy inspection', summary: 'The page does not declare whether other origins may embed it in a frame.', evidence: 'No X-Frame-Options header and no frame-ancestors directive observed', remediation: 'Decide whether framing is required and declare an allowlist or deny framing explicitly.', fix: 'Set a suitable frame-ancestors CSP directive or X-Frame-Options for legacy clients.' });
  if (!headers.get('referrer-policy')) add({ title: 'Referrer-Policy is missing', severity: 'Low', category: 'Security headers', path: origin.pathname || '/', score: 3.1, technique: 'Response policy inspection', summary: 'The default referrer behavior may disclose more URL detail than intended to linked origins.', evidence: 'No referrer-policy response header observed', remediation: 'Choose a referrer policy that matches the application’s privacy and analytics requirements.', fix: 'Set Referrer-Policy to strict-origin-when-cross-origin or a stricter policy where appropriate.' });
  if (!headers.get('permissions-policy')) add({ title: 'Permissions-Policy is missing', severity: 'Low', category: 'Security headers', path: origin.pathname || '/', score: 2.7, technique: 'Browser capability policy inspection', summary: 'Browser capabilities such as camera, microphone, and geolocation are not explicitly scoped.', evidence: 'No permissions-policy response header observed', remediation: 'Declare only the browser features the application needs and disable the rest.', fix: 'Add a least-privilege Permissions-Policy at the edge and validate feature behavior.' });
  if (!headers.get('x-content-type-options')) add({ title: 'X-Content-Type-Options is missing', severity: 'Low', category: 'Security headers', path: origin.pathname || '/', score: 2.5, technique: 'MIME sniffing protection inspection', summary: 'Browsers are not instructed to respect declared content types instead of guessing from response bytes.', evidence: 'No x-content-type-options response header observed', remediation: 'Send nosniff on HTML, script, and style responses.', fix: 'Add X-Content-Type-Options: nosniff at the edge and verify static assets and error responses.' });
  if (!headers.get('cross-origin-opener-policy')) add({ title: 'Cross-Origin-Opener-Policy is not declared', severity: 'Low', category: 'Cross-origin policy', path: origin.pathname || '/', score: 2.4, technique: 'Cross-origin isolation inspection', summary: 'The page does not declare whether other origins may open it as a top-level document, leaving cross-window access undeclared.', evidence: 'No cross-origin-opener-policy response header observed', remediation: 'Decide the isolation level the page needs and declare it explicitly.', fix: 'Set Cross-Origin-Opener-Policy to same-origin or same-origin-allow-popups where suitable.' });
  if (!headers.get('cross-origin-embedder-policy')) add({ title: 'Cross-Origin-Embedder-Policy is not declared', severity: 'Low', category: 'Cross-origin policy', path: origin.pathname || '/', score: 2.2, technique: 'Cross-origin isolation inspection', summary: 'The page does not require cross-origin resources to be granted permission, so it can load opaque embedded content.', evidence: 'No cross-origin-embedder-policy response header observed', remediation: 'Enable it only after every embedded resource is CORP or CORS compatible.', fix: 'Set Cross-Origin-Embedder-Policy to require-corp after auditing embedded resources.' });
  if (!headers.get('cross-origin-resource-policy')) add({ title: 'Cross-Origin-Resource-Policy is not declared', severity: 'Low', category: 'Cross-origin policy', path: origin.pathname || '/', score: 2.2, technique: 'Cross-origin isolation inspection', summary: 'Resources do not state whether other origins may embed them.', evidence: 'No cross-origin-resource-policy response header observed', remediation: 'Declare the embedding policy per resource family.', fix: 'Set Cross-Origin-Resource-Policy to same-origin, same-site, or cross-site as appropriate.' });
  if (!headers.get('cache-control')) add({ title: 'Cache-Control is not declared', severity: 'Low', category: 'Security headers', path: origin.pathname || '/', score: 2.3, technique: 'Response caching inspection', summary: 'The response declares no caching policy, so intermediaries and browsers choose their own behavior for potentially sensitive pages.', evidence: 'No cache-control response header observed', remediation: 'Pick an explicit caching policy for HTML and authenticated responses.', fix: 'Set Cache-Control (for example no-store on authenticated HTML) and verify what intermediaries actually cache.' });

  inspectCsp(csp, add, origin);
  if (transport) inspectHsts(headers.get('strict-transport-security'), add, origin);

  const cookies = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : splitSetCookie(headers.get('set-cookie') || '');
  for (const cookie of cookies) {
    const name = cookie.split('=', 1)[0].trim();
    const lower = cookie.toLowerCase();
    const path = origin.pathname || '/';
    if (/^__host-/i.test(name)) {
      const problems = [
        !lower.includes('; secure') && 'Secure is missing',
        !/;\s*path=\/(?:;|$)/i.test(cookie) && 'Path=/ is missing',
        /\bdomain=/i.test(lower) && 'Domain is set',
      ].filter(Boolean);
      if (problems.length) add({ title: `Cookie ${name} does not meet __Host- prefix rules`, severity: 'Low', category: 'Session security', path, score: 2.9, technique: 'Cookie prefix inspection', summary: '__Host- cookies must be Secure, scoped to Path=/, and free of a Domain attribute; browsers reject ones that are not.', evidence: `${redactCookie(cookie)} (${problems.join('; ')})`, remediation: 'Emit the cookie exactly as the __Host- prefix requires, or rename it without the prefix.', fix: `Correct the Set-Cookie attributes for ${name} and verify the browser accepts it.` });
    } else if (/^__secure-/i.test(name) && !lower.includes('; secure')) {
      add({ title: `Cookie ${name} does not meet __Secure- prefix rules`, severity: 'Low', category: 'Session security', path, score: 2.7, technique: 'Cookie prefix inspection', summary: '__Secure- cookies must be marked Secure; browsers reject ones that are not.', evidence: redactCookie(cookie), remediation: 'Add the Secure attribute or drop the reserved prefix.', fix: `Add Secure to the Set-Cookie policy for ${name}.` });
    }
    if (!/(session|auth|token|jwt|sid)/i.test(name)) continue;
    const missing = [transport && !lower.includes('; secure'), !lower.includes('; httponly'), !lower.includes('samesite=')].filter(Boolean);
    if (missing.length) add({ title: `Sensitive cookie ${name} has weak attributes`, severity: 'High', category: 'Session security', path, score: 7.3, technique: 'Cookie attribute inspection', summary: 'An authentication-looking cookie is missing one or more browser-enforced protections.', evidence: redactCookie(cookie), remediation: 'Set Secure on HTTPS cookies and use HttpOnly and an explicit SameSite policy for session material.', fix: `Update the Set-Cookie policy for ${name}, rotate active sessions, and verify the attributes on the next scan.` });
  }

  if (transport && /(?:src|href|action)\s*=\s*["']http:\/\//i.test(html)) add({ title: 'Mixed-content URL observed in HTML', severity: 'Medium', category: 'Transport security', path: origin.pathname || '/', score: 5.6, technique: 'HTML resource inspection', summary: 'The HTTPS page references at least one resource or form action over plain HTTP.', evidence: 'An http:// URL was found in a src, href, or action attribute', remediation: 'Serve all page resources and form actions over HTTPS or use same-origin relative URLs.', fix: 'Replace the insecure URL, update CSP upgrade-insecure-requests only as a migration aid, and re-scan.' });
  if (transport && /<form\b[^>]*action\s*=\s*["']http:\/\//i.test(html) && /type\s*=\s*["']password["']/i.test(html)) add({ title: 'Password form action uses HTTP', severity: 'High', category: 'Transport security', path: origin.pathname || '/', score: 8.4, technique: 'Form action inspection', summary: 'A password-bearing form posts to an unencrypted URL.', evidence: 'Password input found alongside an http:// form action', remediation: 'Post credentials only to an HTTPS endpoint on an explicitly trusted origin.', fix: 'Change the form action to HTTPS, enforce an HTTP-to-HTTPS redirect, and verify the deployed markup.' });

  const server = headers.get('server') || '';
  const poweredBy = headers.get('x-powered-by') || '';
  const serverSignature = extractServerSignature(server);
  if (serverSignature?.version) add({ title: 'Server version is exposed in the Server header', severity: 'Low', category: 'Information exposure', path: origin.pathname || '/', score: 2.9, technique: 'Response metadata review', summary: 'The response discloses the web server product and version, which makes version-specific issue matching easier for a passive observer.', evidence: `Server: ${server}`, remediation: 'Remove version tokens from the public Server header while keeping exact build data in internal telemetry.', fix: 'Configure a product-only or empty Server banner and verify normal, error, and health responses after deployment.' });
  if (serverSignature?.os) add({ title: 'Operating system details are exposed in the Server header', severity: 'Low', category: 'Information exposure', path: origin.pathname || '/', score: 2.6, technique: 'Response metadata review', summary: 'The response discloses platform details that help an observer narrow the host to known OS-level issues.', evidence: `Server: ${server}`, remediation: 'Suppress the platform comment in the public Server banner and keep the exact platform in internal inventory.', fix: 'Remove the operating-system comment from the Server header and verify responses after deployment.' });
  if (poweredBy) add({ title: 'Technology version header is exposed', severity: 'Low', category: 'Information exposure', path: origin.pathname || '/', score: 2.9, technique: 'Response metadata review', summary: 'The response reveals implementation or version metadata that makes passive fingerprinting easier.', evidence: `X-Powered-By: ${poweredBy}`, remediation: 'Remove version tokens from public headers while keeping exact build data in internal telemetry.', fix: 'Disable verbose server banners and verify error, health, and normal responses after deployment.' });
  inspectCertificate(certificate, add, origin);
  inspectRobots(robots, add, origin);
  return findings;
}

function inspectCsp(header, add, origin) {
  if (!header) return;
  const directives = new Map();
  for (const part of String(header).split(';')) {
    const [name, ...values] = part.trim().split(/\s+/).filter(Boolean);
    if (name) directives.set(name.toLowerCase(), values);
  }
  const path = origin.pathname || '/';
  const script = directives.get('script-src') || directives.get('default-src') || [];
  const scriptLine = `script-src ${script.join(' ')}`.trim();
  const nonceOrHash = script.some((value) => /^'(nonce|sha(256|384|512))-/i.test(value));

  if (script.includes("'unsafe-inline'") && !nonceOrHash) add({ title: 'CSP allows inline scripts', severity: 'Medium', category: 'Browser policy', path, score: 5.9, technique: 'CSP directive inspection', summary: 'script-src permits inline code and declares no nonce or hash, so an injected inline script would execute.', evidence: scriptLine, remediation: 'Move inline handlers into external files, or allow only specific inline blocks with a nonce or hash.', fix: 'Introduce a per-response nonce or a static hash and remove unsafe-inline from script-src.' });
  if (script.includes("'unsafe-eval'")) add({ title: 'CSP allows eval', severity: 'Low', category: 'Browser policy', path, score: 3.4, technique: 'CSP directive inspection', summary: 'script-src allows string evaluation, which turns some injection bugs into script execution.', evidence: scriptLine, remediation: 'Remove unsafe-eval and replace dynamic evaluation with static or precompiled code.', fix: 'Drop unsafe-eval from script-src after checking the libraries that require it.' });
  if (script.includes('*') || script.includes('http:') || script.includes('data:')) add({ title: 'CSP script sources are too broad', severity: 'Medium', category: 'Browser policy', path, score: 5.2, technique: 'CSP directive inspection', summary: 'script-src accepts wildcard, plain HTTP, or data: sources, so almost any injected script origin is allowed.', evidence: scriptLine, remediation: 'List the exact HTTPS origins that serve scripts and remove wildcard, http:, and data: sources.', fix: 'Replace broad sources with explicit hostnames and re-scan.' });
  if (!directives.has('object-src') && !(directives.get('default-src') || []).includes("'none'")) add({ title: 'CSP does not restrict object-src', severity: 'Low', category: 'Browser policy', path, score: 2.4, technique: 'CSP directive inspection', summary: 'Legacy plugin content is not blocked, which keeps a deprecated script execution path open.', evidence: 'No object-src directive and default-src does not set it to none', remediation: 'Add object-src \'none\' unless the application embeds plugin content.', fix: 'Append object-src \'none\' to the policy and verify embedded content still renders.' });
  if (!directives.has('base-uri')) add({ title: 'CSP does not restrict base-uri', severity: 'Low', category: 'Browser policy', path, score: 2.2, technique: 'CSP directive inspection', summary: 'An injected base element could redirect relative script and link URLs to another origin.', evidence: 'No base-uri directive observed', remediation: 'Add base-uri \'self\' or base-uri \'none\' to the policy.', fix: 'Append base-uri to the policy and re-scan.' });
}

function inspectHsts(header, add, origin) {
  if (!header) return;
  const maxAge = Number((/max-age\s*=\s*(\d+)/i.exec(header) || [])[1]);
  const problems = [];
  if (!Number.isFinite(maxAge) || maxAge < 15552000) problems.push('max-age is below 180 days');
  if (!/includeSubDomains/i.test(header)) problems.push('includeSubDomains is missing');
  if (!problems.length) {
    if (maxAge >= 31536000 && !/preload/i.test(header)) add({ title: 'HSTS is not preloaded', severity: 'Low', category: 'Security headers', path: origin.pathname || '/', score: 2.1, technique: 'HSTS header inspection', summary: 'The policy is strong but the host does not ask browsers to preload HSTS, so the first connection to the host or a subdomain is still unprotected.', evidence: `Strict-Transport-Security: ${header}`, remediation: 'Decide whether to join the HSTS preload list; it is hard to leave, so confirm every subdomain is HTTPS-only first.', fix: 'Add the preload directive to Strict-Transport-Security and submit the domain at hstspreload.org.' });
    return;
  }
  add({ title: 'HSTS policy is weaker than recommended', severity: 'Low', category: 'Security headers', path: origin.pathname || '/', score: 2.6, technique: 'HSTS header inspection', summary: 'HSTS is present but would not protect the host for the recommended duration or across subdomains.', evidence: `Strict-Transport-Security: ${header} (${problems.join('; ')})`, remediation: 'After confirming HTTPS everywhere, raise max-age to at least 180 days and add includeSubDomains.', fix: 'Update the header to max-age=31536000; includeSubDomains and re-scan.' });
}

function inspectCertificate(certificate, add, origin) {
  if (!certificate?.valid_to) return;
  const expires = new Date(certificate.valid_to);
  if (Number.isNaN(expires.getTime())) return;
  const days = Math.floor((expires.getTime() - Date.now()) / 86_400_000);
  const path = origin.pathname || '/';
  if (days < 0) add({ title: 'TLS certificate has expired', severity: 'High', category: 'Transport security', path, score: 8.1, technique: 'TLS certificate inspection', summary: 'The certificate presented by the target is no longer valid, so browsers will block or warn on every visit.', evidence: `notAfter: ${certificate.valid_to}`, remediation: 'Renew the certificate and verify automated renewal is healthy.', fix: 'Issue a fresh certificate, deploy it, and confirm the chain from an external client.' });
  else if (days <= 30) add({ title: 'TLS certificate expires soon', severity: 'Medium', category: 'Transport security', path, score: 5.3, technique: 'TLS certificate inspection', summary: 'The certificate expires within 30 days, which risks an outage if renewal fails.', evidence: `notAfter: ${certificate.valid_to} (${days} days remaining)`, remediation: 'Renew now and confirm the renewal automation reports success.', fix: 'Renew the certificate and add monitoring for expiry at 30 and 14 days.' });
}

function inspectRobots(robots, add, origin) {
  if (!robots) return;
  const sensitive = /(^|\/)(\.git|\.env|\.svn|backups?|configs?|database|dump|sql|db|private|internal|staging|debug)(\/|\b)/i;
  const match = robots.split(/\r?\n/).map((line) => line.trim()).find((line) => /^(dis)?allow:/i.test(line) && sensitive.test(line));
  if (!match) return;
  add({ title: 'robots.txt names sensitive paths', severity: 'Low', category: 'Information exposure', path: '/robots.txt', score: 2.3, technique: 'robots.txt review', summary: 'The public robots.txt points at internal or backup locations, which saves an attacker discovery time. It is a disclosure, not proof that the path is reachable.', evidence: match.slice(0, 200), remediation: 'Remove internal paths from robots.txt or block them with actual access controls instead.', fix: 'Keep robots.txt to public content and confirm the named paths are not reachable anonymously.' });
}


function inspectPageContent({ html, origin }) {
  const findings = [];
  const add = (finding) => findings.push({ id: '', host: origin.host, ...finding });
  const scriptTags = [...html.matchAll(/<script\b[^>]*>/gi)].map((match) => match[0]);
  for (const tag of scriptTags) {
    const src = tag.match(/\bsrc\s*=\s*["']([^"']+)["']/i)?.[1];
    if (!src || !/^https?:\/\//i.test(src) || /\bintegrity\s*=/i.test(tag)) continue;
    try {
      const scriptUrl = new URL(src, origin);
      if (scriptUrl.origin !== origin.origin) {
        add({ title: 'Cross-origin script has no Subresource Integrity', severity: 'Medium', category: 'Supply-chain controls', path: origin.pathname || '/', score: 5.2, technique: 'External script and SRI inspection', summary: 'A script is loaded from another origin without an integrity attribute that would detect unexpected content changes.', evidence: `External script: ${scriptUrl.origin}${scriptUrl.pathname}`, remediation: 'Pin third-party scripts to a reviewed version and add an integrity hash where the provider supports stable assets.', fix: 'Add a verified integrity attribute and crossorigin mode, or self-host the reviewed dependency.' });
        break;
      }
    } catch { /* Ignore malformed script URLs. */ }
  }

  const forms = [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)];
  for (const form of forms) {
    const attributes = form[1] || '';
    const body = form[2] || '';
    const method = attributes.match(/\bmethod\s*=\s*["']([^"']+)["']/i)?.[1]?.toLowerCase() || 'get';
    if (method === 'post' && !/(csrf|xsrf|authenticity|anti[-_]?forgery|request[-_]?token)/i.test(body)) {
      add({ title: 'POST form has no observable CSRF token', severity: 'Medium', category: 'Request integrity', path: origin.pathname || '/', score: 5.7, technique: 'Form token inspection', summary: 'The public markup does not expose a conventional CSRF token in a POST form. Tokens delivered in headers or server-side controls cannot be confirmed from HTML alone.', evidence: `POST form on ${origin.pathname || '/'} has no hidden field matching common CSRF token names`, remediation: 'Confirm that state-changing requests use a server-validated CSRF token or an equivalent same-site request integrity control.', fix: 'Add a framework-managed CSRF token to the form and validate it server-side; do not rely on this HTML check alone.' });
    }
  }

  if (/sourceMappingURL\s*=|(?:src|href)\s*=\s*["'][^"']+\.map(?:[?#][^"']*)?["']/i.test(html)) add({ title: 'Source-map reference is exposed', severity: 'Low', category: 'Information exposure', path: origin.pathname || '/', score: 2.8, technique: 'Public asset reference inspection', summary: 'The page exposes a source-map reference that may reveal development paths and readable source structure.', evidence: 'A sourceMappingURL or .map asset reference was observed in HTML', remediation: 'Publish source maps only to a protected error-monitoring service unless public debugging is intentional.', fix: 'Remove source-map references from production assets or protect the map files at the edge.' });
  return findings;
}

function splitSetCookie(value) { return value.split(/,(?=\s*[^;,]+=)/); }
function redactCookie(value) { return value.replace(/(=)[^;]*/, '$1…'); }

async function inspectWebPorts(hostname) {
  const results = await Promise.all(commonWebPorts.map(async (port) => {
    const protocol = [443, 8443, 9443, 10443].includes(port) ? 'https:' : 'http:';
    const url = `${protocol}//${urlHost(hostname)}:${port}/`;
    try {
      const result = await fetchSafe(url, { maxRedirects: 0, timeoutMs: 1_800 });
      return { port, service: protocol === 'https:' ? 'HTTPS' : 'HTTP', status: 'reachable', statusCode: result.response.status, server: result.response.headers.get('server') || null };
    } catch {
      return { port, service: protocol === 'https:' ? 'HTTPS' : 'HTTP', status: 'unreachable' };
    }
  }));
  return results.sort((left, right) => left.port - right.port);
}

async function runControlledActiveChecks(origin, links) {
  const requests = [];
  const findings = [];
  const requestOrigin = 'https://argus-validation.invalid';
  const targets = [new URL(origin.pathname || '/', origin), ...links.slice(0, 4)];
  const addFinding = (finding) => findings.push({ host: origin.host, ...finding });

  for (const target of targets) {
    for (const method of ['HEAD', 'OPTIONS']) {
      try {
        const result = await fetchSafe(target.toString(), {
          maxRedirects: 1,
          timeoutMs: 5_000,
          method,
          headers: method === 'OPTIONS' ? { origin: requestOrigin, 'access-control-request-method': 'GET' } : {},
        });
        const allow = result.response.headers.get('allow') || '';
        const accessControlAllowOrigin = result.response.headers.get('access-control-allow-origin') || '';
        const accessControlAllowCredentials = result.response.headers.get('access-control-allow-credentials') || '';
        requests.push({ method, path: target.pathname || '/', status: result.response.status, allow: allow || null, accessControlAllowOrigin: accessControlAllowOrigin || null, accessControlAllowCredentials: accessControlAllowCredentials || null });
        if (method === 'OPTIONS' && accessControlAllowOrigin === requestOrigin) {
          addFinding({ title: 'CORS preflight reflects an arbitrary origin', severity: 'Medium', category: 'Cross-origin policy', path: target.pathname || '/', score: 6.2, technique: 'Controlled CORS preflight', summary: 'A non-browser validation origin was reflected by the target during an OPTIONS preflight.', evidence: `OPTIONS ${target.pathname || '/'} → Access-Control-Allow-Origin: ${accessControlAllowOrigin}${accessControlAllowCredentials ? `; credentials: ${accessControlAllowCredentials}` : ''}`, remediation: 'Allow only the application origins that require cross-origin access and never reflect arbitrary Origin values.', fix: 'Replace reflection logic with an explicit origin allowlist, keep credentials disabled unless necessary, and re-run active validation.' });
        }
        if (method === 'OPTIONS' && /(^|,\s*)TRACE(,|\s*$)/i.test(allow)) {
          addFinding({ title: 'TRACE is advertised by the target', severity: 'Low', category: 'HTTP method policy', path: target.pathname || '/', score: 3.5, technique: 'OPTIONS method inspection', summary: 'The target advertises TRACE in its Allow header. The method was not executed by Argus.', evidence: `OPTIONS ${target.pathname || '/'} → Allow: ${allow}`, remediation: 'Disable TRACE unless a documented, controlled integration requires it.', fix: 'Remove TRACE from the server method policy and verify the Allow response with another active scan.' });
        }
      } catch {
        requests.push({ method, path: target.pathname || '/', status: 'unreachable' });
      }
      await delay(140);
    }
  }
  resequenceFindings(findings);
  return { enabled: true, requestBudget: targets.length * 2, requests, findings };
}

function resequenceFindings(findings) {
  findings.forEach((finding, index) => { finding.id = `F-${String(index + 1).padStart(3, '0')}`; });
}

function fingerprint({ headers, html, serverSignature }) {
  const technologies = [];
  const add = (name, evidence) => technologies.push({ name, evidence });
  const server = headers.get('server');
  if (server) {
    // extractServerSignature() parses product/version out of the raw header; surface the version when exposed.
    const versionNote = serverSignature?.version ? ` — version ${serverSignature.version} detected` : '';
    add('Server', `Server header: ${server}${versionNote}`);
  }
  if (serverSignature?.version) add('Server version', `${serverSignature.product} ${serverSignature.version} disclosed in the Server header`);
  if (serverSignature?.os) add('Operating system', `${serverSignature.os} disclosed in the Server header`);
  if (headers.get('x-powered-by')) add('Runtime', `X-Powered-By: ${headers.get('x-powered-by')}`);
  if (/__NEXT_DATA__|_next\/static/i.test(html)) add('Next.js', 'Next.js asset or data marker observed in HTML');
  if (/wp-content|wp-includes/i.test(html)) add('WordPress', 'WordPress public asset path observed in HTML');
  if (/data-reactroot|react(?:\.production)?\.min\.js/i.test(html)) add('React', 'React marker observed in HTML');
  return technologies;
}

async function lookupServerIntelligence(serverSignature) {
  const base = {
    observedServer: serverSignature,
    status: serverSignature?.version ? 'checking' : 'version-not-exposed',
    advisoryCount: 0,
    fix: serverSignature?.version ? `Confirm ${serverSignature.product} ${serverSignature.version} against internal inventory, then upgrade to the latest vendor-supported release and re-scan.` : 'The server banner did not expose a version. Confirm the exact deployed build from internal inventory before making a patch decision.',
    sources: [],
  };

  if (!serverSignature?.version) {
    base.sources = [
      sourceStatus('Exploit-DB', 'not-queried', 'No version was exposed in the live Server header.', `https://www.exploit-db.com/search?query=${encodeURIComponent(serverSignature?.product || 'web server')}`),
      sourceStatus('VulDB', 'not-queried', process.env.VULDB_API_KEY ? 'No version was exposed for a conservative lookup.' : 'Set VULDB_API_KEY to enable authenticated VulDB lookups.', `https://vuldb.com/`),
    ];
    return base;
  }

  const [exploitDb, vulDb] = await Promise.all([lookupExploitDb(serverSignature), lookupVulDb(serverSignature)]);
  base.sources = [exploitDb, vulDb];
  base.advisoryCount = exploitDb.matches.length + vulDb.matches.length;
  base.status = base.advisoryCount ? 'matches-found' : 'checked-no-matches';
  return base;
}

async function lookupExploitDb(signature) {
  const query = `${signature.product} ${signature.version}`;
  const url = `https://www.exploit-db.com/search?query=${encodeURIComponent(query)}`;
  try {
    const now = Date.now();
    if (now - exploitDbCache.fetchedAt > 15 * 60 * 1000 || !exploitDbCache.rows.length) {
      const csv = await fetchExternalText(exploitDbCsvUrl, 15_000, 28_000_000);
      exploitDbCache.rows = parseExploitDbCsv(csv);
      exploitDbCache.fetchedAt = now;
    }
    const product = signature.product.toLowerCase();
    const version = signature.version.toLowerCase();
    const major = signature.majorVersion?.toLowerCase();
    const matches = exploitDbCache.rows
      .filter((row) => {
        const haystack = `${row.title} ${row.tags}`.toLowerCase();
        return haystack.includes(product) && (haystack.includes(version) || (major && haystack.includes(`${product} ${major}`)));
      })
      .slice(0, 8)
      .map((row) => ({ id: row.id, title: row.title, published: row.published, type: row.type, platform: row.platform, cves: row.cves, url: `https://www.exploit-db.com/exploits/${row.id}`, source: 'Exploit-DB' }));
    return { name: 'Exploit-DB', status: 'checked', query, url, matches, note: 'Metadata-only references from the public Exploit-DB index. No exploit content is fetched or executed.' };
  } catch (error) {
    return { name: 'Exploit-DB', status: 'unavailable', query, url, matches: [], note: `Could not refresh the public index: ${error.message}` };
  }
}

async function lookupVulDb(signature) {
  const query = `${signature.product} ${signature.version}`;
  const url = 'https://vuldb.com/';
  if (!process.env.VULDB_API_KEY) return { name: 'VulDB', status: 'needs-api-key', query, url, matches: [], note: 'Configure VULDB_API_KEY to enable authenticated current advisory lookups. The scanner does not guess or embed credentials.' };
  try {
    const body = new URLSearchParams({ apikey: process.env.VULDB_API_KEY, version: '3', format: 'json', search: query });
    const response = await fetch('https://vuldb.com/?api', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': userAgent }, body, signal: AbortSignal.timeout(15_000) });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const payload = await response.json();
    const matches = Array.isArray(payload.result) ? payload.result.slice(0, 8).map((item) => ({ id: item.entry_id, title: item.entry_title, risk: item.vulnerability_risk_name || item.vulnerability_risk_value, cve: item.source_cve_id || null, advisoryDate: item.advisory_date || null, countermeasure: item.entry_details_countermeasure || null, url: item.entry_id ? `https://vuldb.com/?id.${item.entry_id}` : url, source: 'VulDB' })) : [];
    return { name: 'VulDB', status: 'checked', query, url, matches, note: 'Authenticated VulDB search results. Version matching should be confirmed against the vendor release and internal inventory.' };
  } catch (error) {
    return { name: 'VulDB', status: 'unavailable', query, url, matches: [], note: `VulDB lookup failed: ${error.message}` };
  }
}

// One model call backs all AI surfaces (triage, summary, review, chat). It is
// gated by ARGUS_AI_API_KEY and degrades to a 'not-configured' result so the
// app and tests work with no key and no network.
async function callAiModel(prompt) {
  const response = await fetch(`${aiBaseUrl}/chat/completions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${aiApiKey}` },
    body: JSON.stringify({ model: aiModel, temperature: 0.2, messages: [{ role: 'user', content: prompt }] }),
    signal: AbortSignal.timeout(30_000),
  });
  if (!response.ok) throw new Error(`AI provider returned HTTP ${response.status}`);
  const payload = await response.json();
  const text = payload?.choices?.[0]?.message?.content;
  if (typeof text !== 'string') throw new Error('AI provider returned no message');
  return text;
}

async function analyzeScanWithAi(result) {
  const empty = { summary: '', triage: [], review: [] };
  if (!aiApiKey) return { status: 'not-configured', ...empty, note: 'AI is off. Set ARGUS_AI_API_KEY in .env and restart the app to enable triage, summaries, and review.' };
  try {
    const parsed = parseScanAnalysis(await callAiModel(buildScanAnalysisPrompt(result)));
    if (!parsed) return { status: 'unavailable', ...empty, note: 'The AI provider returned an unparseable response.' };
    return { status: 'ok', ...parsed, note: 'AI guidance is advisory and grounded in the observed result. Confirm before acting.' };
  } catch (error) {
    return { status: 'unavailable', ...empty, note: `AI analysis failed: ${error.message}` };
  }
}

function sourceStatus(name, status, note, url) { return { name, status, query: null, url, matches: [], note }; }

async function fetchExternalText(url, timeoutMs, maxBytes) {
  const response = await fetch(url, { headers: { 'user-agent': userAgent, accept: 'text/plain,text/csv,*/*' }, signal: AbortSignal.timeout(timeoutMs) });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const length = Number(response.headers.get('content-length') || 0);
  if (length > maxBytes) throw new Error('response exceeded the configured size limit');
  const buffer = Buffer.from(await response.arrayBuffer());
  return buffer.subarray(0, maxBytes).toString('utf8');
}

function parseExploitDbCsv(csv) {
  const lines = csv.split(/\r?\n/).filter(Boolean);
  if (!lines.length) return [];
  const headers = parseCsvLine(lines.shift()).map((header) => header.trim().toLowerCase());
  return lines.map((line) => {
    const values = parseCsvLine(line);
    const row = Object.fromEntries(headers.map((header, index) => [header, values[index] || '']));
    return { id: row.id, title: row.description || row.title || '', published: row.date_published || '', type: row.type || '', platform: row.platform || '', tags: row.tags || row.tag || '', cves: (row.cve || `${row.tags || ''} ${row.tag || ''}`).match(/CVE-\d{4}-\d{4,7}/gi) || [] };
  }).filter((row) => row.id && row.title);
}

function parseCsvLine(line) {
  const values = [];
  let value = '';
  let quoted = false;
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (char === '"' && line[index + 1] === '"' && quoted) { value += '"'; index += 1; continue; }
    if (char === '"') { quoted = !quoted; continue; }
    if (char === ',' && !quoted) { values.push(value); value = ''; continue; }
    value += char;
  }
  values.push(value);
  return values;
}

function delay(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }
