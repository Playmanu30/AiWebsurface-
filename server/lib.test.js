import test from 'node:test';
import assert from 'node:assert/strict';
import { calculatePosture, createRateLimiter, hashPassword, isAllowedHost, isPrivateAddress, parseAllowlist, safeEqual, verifyPasswordHash } from './lib.js';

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

test('posture caps the cost of one category and grades the score', () => {
  assert.deepEqual(calculatePosture([]), { score: 100, grade: 'A' });
  assert.deepEqual(calculatePosture([{ severity: 'Low', category: 'Security headers' }]), { score: 97, grade: 'A' });

  const crowded = Array.from({ length: 10 }, () => ({ severity: 'Low', category: 'Security headers' }));
  assert.deepEqual(calculatePosture(crowded), { score: 82, grade: 'B' });

  const twoHighs = [{ severity: 'High', category: 'Transport security' }, { severity: 'High', category: 'Session security' }];
  assert.deepEqual(calculatePosture(twoHighs), { score: 64, grade: 'C' });
});
