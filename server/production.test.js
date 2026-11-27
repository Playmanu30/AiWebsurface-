import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

// Runs the real entrypoint in a child process because module-level config is
// captured at import time and this suite must not share state with app.test.js.
const entry = path.join(path.dirname(fileURLToPath(import.meta.url)), 'index.js');

test('production start refuses to run without credentials and allowlist', () => {
  const result = spawnSync(process.execPath, [entry], {
    env: {
      ...process.env,
      NODE_ENV: 'production',
      ARGUS_USER: '',
      ARGUS_PASSWORD: '',
      ARGUS_PASSWORD_HASH: '',
      ARGUS_ALLOWED_TARGETS: '',
    },
    encoding: 'utf8',
  });
  assert.equal(result.status, 1, `stdout: ${result.stdout} stderr: ${result.stderr}`);
  assert.match(result.stderr, /Refusing to start in production without/);
});
