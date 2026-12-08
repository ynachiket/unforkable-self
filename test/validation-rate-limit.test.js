'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Low rate limit for this file only — each test file runs in its own process.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-rl-')), 'test.db');
process.env.RATE_LIMIT_MAX = '3';
process.env.RATE_LIMIT_WINDOW_MS = '60000';
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app } = require('../src/server');

let server, base;
test.before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());

async function post(p, body) {
  const res = await fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return { status: res.status, data: await res.json() };
}

test('verify rejects invalid input with 400', async () => {
  const badAmount = await post('/api/verify', { passport_id: 'maya-002', receipt_id: 'x', amount: 'abc' });
  assert.equal(badAmount.status, 400);
  assert.equal(badAmount.data.error, 'invalid_input');

  const missing = await post('/api/verify', {});
  assert.equal(missing.status, 400);
  assert.ok(['invalid_input', 'missing_fields'].includes(missing.data.error));
});

test('receipts rejects invalid input with 400', async () => {
  const badAction = await post('/api/receipts', { passport_id: 'maya-002', action: 'steal', merchant: 'Shop', amount: 10 });
  assert.equal(badAction.status, 400);
  assert.equal(badAction.data.error, 'invalid_input');

  const badAmount = await post('/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: -5 });
  assert.equal(badAmount.status, 400);

  const badCurrency = await post('/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 10, currency: 'usd' });
  assert.equal(badCurrency.status, 400);
});

test('rate limiting returns 429 after the limit', async () => {
  // Limit is 3 per minute for /api/verify in this file. The two 400s above
  // already count, so the next verify should be the 3rd, then 429.
  const third = await post('/api/verify', { passport_id: 'maya-002', receipt_id: 'nope' });
  assert.ok([404, 400].includes(third.status), `expected 404/400, got ${third.status}`);

  const limited = await post('/api/verify', { passport_id: 'maya-002', receipt_id: 'nope' });
  assert.equal(limited.status, 429);
  assert.equal(limited.data.error, 'rate_limited');
  assert.equal(limited.data.scope, 'global', 'this 429 must come from the global per-IP limiter, not the per-passport one (cap 10, only 4 Maya attempts here)');
  assert.ok(typeof limited.data.retry_after_seconds === 'number');
});
