import { hashPassword } from '../server/lib.js';

const chunks = [];
process.stdin.on('data', (chunk) => chunks.push(chunk));
process.stdin.on('end', () => {
  const password = Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
  if (!password) {
    console.error('Pipe the password on stdin: node scripts/hash-password.mjs < secret.txt');
    process.exit(1);
  }
  console.log(hashPassword(password));
});
