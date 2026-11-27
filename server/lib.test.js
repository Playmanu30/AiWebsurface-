import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { calculatePosture, createOAuth2Helper, createRateLimiter, createSessionManager, createReportGenerator, extractServerSignature, buildScanAnalysisPrompt, buildChatPrompt, parseScanAnalysis, hashPassword, isAllowedHost, isPrivateAddress, parseAllowlist, safeEqual, validateJwtToken, verifyPasswordHash } from './lib.js';

test('private, loopback, link-local, and mapped addresses are blocked', () => {
  const blocked = ['0.0.0.0', '127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '192.0.0.8', '169.254.169.254', '100.64.0.1', '224.0.0.1', '::1', '::', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1', '::ffff:169.254.169.254'];
  for (const address of blocked) assert.equal(isPrivateAddress(address), true, address);
});

test('public addresses stay allowed', () => {
  for (const address of ['1.1.1.1', '8.8.8.8', '93.184.216.34', '2606:4700:4700::1111', '::ffff:93.184.216.34']) {
    assert.equal(isPrivateAddress(address), false, address);
  }
});

test('allowlist entries accept the apex and its subdomains only', () => {
  const list = parseAllowlist(' example.com, .corp.example ,*.internal.example,');
  assert.deepEqual(list, ['example.com', 'corp.example', 'internal.example']);
  assert.equal(isAllowedHost('example.com', list), true);
  assert.equal(isAllowedHost('WWW.Example.com', list), true);
  assert.equal(isAllowedHost('a.b.corp.example', list), true);
  assert.equal(isAllowedHost('notexample.com', list), false);
  assert.equal(isAllowedHost('example.com.evil.test', list), false);
  assert.equal(isAllowedHost('anything.test', []), true);
});

test('allowlist handles IPv6 literals and the explicit wildcard', () => {
  assert.equal(isAllowedHost('[::1]', parseAllowlist('::1')), true);
  assert.equal(isAllowedHost('[::1]', parseAllowlist('[::1]')), true);
  assert.equal(isAllowedHost('::1', parseAllowlist('::1')), true);
  assert.equal(isAllowedHost('example.com', parseAllowlist('::1')), false);
  assert.deepEqual(parseAllowlist('*'), ['*']);
  assert.equal(isAllowedHost('anything.test', parseAllowlist('*')), true);
});

test('rate limiter allows the budget then reports retry-after', () => {
  const check = createRateLimiter({ windowMs: 1000, max: 2 });
  assert.equal(check('ip').allowed, true);
  assert.equal(check('ip').allowed, true);
  const blocked = check('ip');
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfter >= 1 && blocked.retryAfter <= 1);
  assert.equal(check('other-ip').allowed, true);
});

test('safeEqual compares without leaking length', () => {
  assert.equal(safeEqual('Basic abc', 'Basic abc'), true);
  assert.equal(safeEqual('Basic abc', 'Basic abd'), false);
  assert.equal(safeEqual('Basic abc', 'Basic abcdef'), false);
});

test('password hashes verify without storing the plaintext', () => {
  const stored = hashPassword('correct horse battery staple');
  assert.match(stored, /^scrypt\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
  assert.equal(verifyPasswordHash('correct horse battery staple', stored), true);
  assert.equal(verifyPasswordHash('correct horse battery stapl', stored), false);
  assert.equal(verifyPasswordHash('correct horse battery staple', 'nonsense'), false);
  assert.equal(verifyPasswordHash('correct horse battery staple', ''), false);
});

test('session manager lists sessions with the id the caller needs to delete them', () => {
  const manager = createSessionManager({ ttl: 60_000, maxSessions: 2 });
  manager.create('sess-1', { type: 'test' });
  assert.deepEqual(manager.list().map((session) => session.id), ['sess-1']);
  assert.equal(manager.validate('sess-1').valid, true);
  assert.equal(manager.delete('sess-1'), true);
  assert.deepEqual(manager.list(), []);
});

test('server signature reports only the product, version, and OS the header exposes', () => {
  assert.deepEqual(extractServerSignature('Apache/2.4.41 (Ubuntu)'), { product: 'apache', version: '2.4.41', majorVersion: '2', os: 'Ubuntu', raw: 'Apache/2.4.41 (Ubuntu)' });
  assert.equal(extractServerSignature('Microsoft-IIS/10.0 (Win64)').os, 'Win64');
  assert.deepEqual(extractServerSignature('TestServer (Ubuntu)'), { product: 'TestServer', version: null, os: 'Ubuntu', raw: 'TestServer (Ubuntu)' });
  assert.deepEqual(extractServerSignature('CloudFront'), { product: 'CloudFront', version: null, os: null, raw: 'CloudFront' });
  assert.equal(extractServerSignature(null), null);
});

test('AI analysis prompt is built only from observed findings', () => {
  const result = {
    target: 'https://example.com',
    posture: { score: 90, grade: 'A' },
    vulnerabilityIntelligence: { observedServer: { raw: 'nginx/1.18.0' } },
    technologies: [{ name: 'Server', evidence: 'Server header: nginx/1.18.0' }],
    findings: [{ id: 'F-001', title: 'CSP allows inline scripts', severity: 'Medium', category: 'Browser policy', summary: 's', evidence: 'e' }],
  };
  const prompt = buildScanAnalysisPrompt(result);
  assert.ok(prompt.includes('CSP allows inline scripts'), 'prompt must include the observed finding');
  assert.ok(prompt.includes('nginx/1.18.0'), 'prompt must include the observed server banner');
  assert.ok(!prompt.includes('invented'), 'prompt must not fabricate findings');
});

test('AI chat prompt carries the question and only observed findings', () => {
  const prompt = buildChatPrompt({ target: 'https://example.com', posture: { score: 90 }, findings: [{ id: 'F-001', title: 'T', severity: 'Low', summary: 's', evidence: 'e' }] }, 'what should I fix first?');
  assert.ok(prompt.includes('what should I fix first?'));
  assert.ok(prompt.includes('F-001'));
});

test('parseScanAnalysis extracts and normalizes the model JSON', () => {
  const text = 'Here you go:\n```json\n{"summary":"S","triage":[{"id":"F-001","priority":"high","why":"w","fix":"f"},{"id":"F-002","priority":"weird","why":"w2"}],"review":[{"id":"F-001","likelyFalsePositive":true,"note":"n"}]}\n```';
  const parsed = parseScanAnalysis(text);
  assert.equal(parsed.summary, 'S');
  assert.deepEqual(parsed.triage.map((t) => t.priority), ['high', 'medium'], 'unknown priority falls back to medium');
  assert.equal(parsed.review[0].likelyFalsePositive, true);
  assert.equal(parseScanAnalysis('not json at all'), null);
  assert.equal(parseScanAnalysis(''), null);
});

test('JWT validation rejects tampered or forged tokens', () => {
  const helper = createOAuth2Helper();
  const token = helper.generateToken('session-1');
  assert.equal(validateJwtToken(token).valid, true, 'a freshly signed token validates');
  const parts = token.split('.');
  const forged = `${parts[0]}.${Buffer.from('{"sub":"attacker"}').toString('base64url')}.${parts[2]}`;
  assert.equal(validateJwtToken(forged).valid, false, 'a swapped payload must fail the signature check');
  assert.equal(validateJwtToken(`${parts[0]}.${parts[1]}.notasignature`).valid, false, 'a bad signature must fail');
});

test('HTML report escapes finding and AI text from the scanned target', async () => {
  const gen = createReportGenerator();
  const outPath = path.join(await fs.mkdtemp(path.join(os.tmpdir(), 'argus-report-')), 'report.html');
  const result = {
    target: 'http://127.0.0.1:8090', posture: { score: 90, grade: 'A' },
    summary: { findings: 1, high: 0, medium: 0, low: 1 }, durationMs: 1000, scannedAt: new Date().toISOString(),
    ai: { status: 'ok', summary: '<img src=x>', triage: [{ id: 'F-001', priority: 'high', why: '<script>why</script>', fix: 'x' }], review: [{ id: 'F-001', likelyFalsePositive: true, note: '<b>note</b>' }], note: 'advisory' },
    findings: [{ id: 'F-001', title: '<script>alert(1)</script>', severity: 'Low', technique: '<em>t</em>', summary: '<img src=x>', remediation: '<b>r</b>' }],
  };
  gen.generateHtml(result, outPath);
  const html = await fs.readFile(outPath, 'utf8');
  assert.ok(!html.includes('<script>alert(1)</script>'), 'finding title must be escaped');
  assert.ok(!html.includes('<img src=x>'), 'summary and AI text must be escaped');
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'escaped finding title present');
  assert.ok(html.includes('AI Analysis'), 'AI section renders');
  await fs.rm(path.dirname(outPath), { recursive: true, force: true });
});

test('posture caps the cost of one category and grades the score', () => {
  assert.deepEqual(calculatePosture([]), { score: 100, grade: 'A' });
  assert.deepEqual(calculatePosture([{ severity: 'Low', category: 'Security headers' }]), { score: 97, grade: 'A' });

  const crowded = Array.from({ length: 10 }, () => ({ severity: 'Low', category: 'Security headers' }));
  assert.deepEqual(calculatePosture(crowded), { score: 82, grade: 'B' });

  const twoHighs = [{ severity: 'High', category: 'Transport security' }, { severity: 'High', category: 'Session security' }];
  assert.deepEqual(calculatePosture(twoHighs), { score: 64, grade: 'C' });
});
