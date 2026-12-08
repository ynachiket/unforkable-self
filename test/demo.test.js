'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const path = require('node:path');

test('npm run demo prints VERIFIED then FAILED and exits 0', { timeout: 30000 }, async () => {
  const out = await new Promise((resolve, reject) => {
    execFile(process.execPath, [path.join(__dirname, '..', 'scripts', 'demo.js')],
      { timeout: 20000 }, (err, stdout, stderr) => {
        if (err) return reject(new Error(`demo exited ${err.code}: ${stdout}\n${stderr}`));
        resolve(stdout);
      });
  });
  assert.match(out, /Verify original receipt → VERIFIED/);
  assert.match(out, /Verify tampered amount \(\$999\) → FAILED \/ receipt_integrity/);
  assert.match(out, /Receipt verified_count is 1/);
  assert.match(out, /Audit trail has both attempts/);
  assert.match(out, /Renew passport 720 days/);
  assert.match(out, /DEMO PASS/);
});
