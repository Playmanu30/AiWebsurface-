import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

process.env.ALLOW_PRIVATE_TARGETS = 'true';
process.env.ARGUS_USER = 'tester';
process.env.ARGUS_PASSWORD = 'secret';
process.env.ARGUS_ALLOWED_TARGETS = '127.0.0.1,::1';
process.env.ARGUS_DATA_DIR = await fs.mkdtemp(path.join(os.tmpdir(), 'argus-test-'));
process.env.ARGUS_AUDIT_LOG = path.join(process.env.ARGUS_DATA_DIR, 'audit.log');

const { app } = await import('./index.js');

const authorization = `Basic ${Buffer.from('tester:secret').toString('base64')}`;
const headers = { authorization, 'content-type': 'application/json' };

const handleTarget = (request, response) => {
  if (request.url === '/robots.txt') {
    response.setHeader('content-type', 'text/plain');
    response.end('User-agent: *\nDisallow: /.git/\nDisallow: /backups/\n');
    return;
  }
  response.setHeader('content-type', 'text/html');
  response.setHeader('server', 'TestServer (Ubuntu)');
  // A policy that is present but weak, a form without a CSRF token, and a
  // second page that repeats both so deduplication can be asserted.
  response.setHeader('content-security-policy', "default-src 'self' 'unsafe-inline'");
  response.end(`<!doctype html><html><head><title>${request.url}</title></head><body><h1>Page</h1><form method="post" action="/submit"><input name="email"><button>Send</button></form><a href="/about">About</a></body></html>`);
};

const target = http.createServer(handleTarget);
const ipv6Target = http.createServer(handleTarget);
const scanner = app.listen(0, '127.0.0.1');
target.listen(0, '127.0.0.1');

// Servers may finish binding before the IPv6 probe below resolves, so check
// server.listening instead of attaching a listener that could never fire.
const listening = (server) => (server.listening ? Promise.resolve() : new Promise((resolve) => server.once('listening', resolve)));

const ipv6Available = await new Promise((resolve) => {
  ipv6Target.once('error', () => resolve(false));
  ipv6Target.once('listening', () => resolve(true));
  ipv6Target.listen(0, '::1');
});
await Promise.all([listening(target), listening(scanner)]);

const targetUrl = `http://127.0.0.1:${target.address().port}/`;
const targetUrlV6 = `http://[::1]:${ipv6Target.address()?.port}/`;
const scannerUrl = `http://127.0.0.1:${scanner.address().port}`;

after(async () => {
  await Promise.all([
    new Promise((resolve) => target.close(resolve)),
    new Promise((resolve) => scanner.close(resolve)),
    ipv6Available ? new Promise((resolve) => ipv6Target.close(resolve)) : Promise.resolve(),
  ]);
  await fs.rm(process.env.ARGUS_DATA_DIR, { recursive: true, force: true });
});

async function waitForScan(id) {
  for (let attempt = 0; attempt < 150; attempt += 1) {
    const job = await (await fetch(`${scannerUrl}/api/scans/${id}`, { headers: { authorization } })).json();
    if (job.state === 'complete' || job.state === 'error') return job;
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  return { state: 'timeout' };
}

test('health is public', async () => {
  const response = await fetch(`${scannerUrl}/api/health`);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).ok, true);
});

test('scan endpoints require authentication', async () => {
  assert.equal((await fetch(`${scannerUrl}/api/scans`)).status, 401);
  const response = await fetch(`${scannerUrl}/api/scans`, { headers: { authorization: authorization } });
  assert.equal(response.status, 200);
});

test('unknown API routes return JSON 404', async () => {
  const response = await fetch(`${scannerUrl}/api/unknown`, { headers: { authorization } });
  assert.equal(response.status, 404);
  assert.equal((await response.json()).error, 'Not found.');
});

test('a scan without explicit authorization is refused', async () => {
  const response = await fetch(`${scannerUrl}/api/scans`, { method: 'POST', headers, body: JSON.stringify({ target: targetUrl, mode: 'passive' }) });
  assert.equal(response.status, 403);
});

test('targets outside the allowlist are refused with the host named', async () => {
  const response = await fetch(`${scannerUrl}/api/scans`, { method: 'POST', headers, body: JSON.stringify({ target: 'http://localhost/', authorized: true, mode: 'passive' }) });
  assert.equal(response.status, 400);
  const { error } = await response.json();
  assert.match(error, /"localhost"/);
  assert.match(error, /ARGUS_ALLOWED_TARGETS/);
});

test('a passive scan completes with observed evidence', async () => {
  const created = await fetch(`${scannerUrl}/api/scans`, { method: 'POST', headers, body: JSON.stringify({ target: targetUrl, authorized: true, mode: 'passive' }) });
  assert.equal(created.status, 202);
  const { id } = await created.json();
  const job = await waitForScan(id);

  assert.equal(job.state, 'complete', job.error);
  const titles = job.result.findings.map((finding) => finding.title);
  assert.ok(titles.includes('CSP allows inline scripts'), 'expected the weak CSP to be reported');
  assert.ok(titles.includes('robots.txt names sensitive paths'), 'expected the robots disclosure to be reported');
  assert.ok(titles.includes('Operating system details are exposed in the Server header'), 'expected the exposed OS detail to be reported');
  assert.ok(titles.includes('Cross-Origin-Opener-Policy is not declared'), 'expected the missing COOP header to be reported');
  assert.ok(titles.includes('Cache-Control is not declared'), 'expected the missing caching policy to be reported');
  assert.ok(job.result.technologies.some((technology) => technology.name === 'Operating system'), 'expected the OS detail in the technology list');
  assert.equal(titles.filter((title) => title === 'POST form has no observable CSRF token').length, 1, 'the same form gap must be reported once across routes');
  assert.equal(job.result.summary.routes >= 2, true);
  assert.ok(job.result.posture.score < 100);
  assert.ok(['A', 'B', 'C', 'D'].includes(job.result.posture.grade));

  // AI is on-demand: no model call per scan, and both AI surfaces degrade cleanly without a key.
  assert.equal(job.result.ai.status, 'not-configured');
  assert.equal((await fetch(`${scannerUrl}/api/ai/ask`, { method: 'POST', headers: { authorization, 'content-type': 'application/json' }, body: JSON.stringify({ question: 'why?' }) })).status, 501);
  assert.equal((await fetch(`${scannerUrl}/api/ai/analyze/${id}`, { method: 'POST', headers: { authorization } })).status, 501);

  const history = await (await fetch(`${scannerUrl}/api/scans`, { headers: { authorization } })).json();
  assert.ok(history.scans.some((scan) => scan.id === id));
});

test('IPv6 loopback targets match their allowlist entry', { skip: !ipv6Available && 'IPv6 loopback is unavailable' }, async () => {
  const created = await fetch(`${scannerUrl}/api/scans`, { method: 'POST', headers, body: JSON.stringify({ target: targetUrlV6, authorized: true, mode: 'passive' }) });
  assert.equal(created.status, 202, await created.clone().text());
  const { id } = await created.json();
  const job = await waitForScan(id);
  assert.equal(job.state, 'complete', job.error);
  assert.equal(job.result.target.startsWith('http://[::1]:'), true);
});
