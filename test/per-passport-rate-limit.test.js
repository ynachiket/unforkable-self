'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Per-passport cap is 3/min here; the global per-IP cap is 100/min, so any
// 429 in this file can only come from the per-passport limiter. Each test
// file runs in its own process, so these env values don't leak elsewhere.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-pprl-')), 'test.db');
process.env.RATE_LIMIT_MAX = '100';
process.env.RATE_LIMIT_WINDOW_MS = '60000';
process.env.PER_PASSPORT_RATE_LIMIT_MAX = '3';
process.env.PER_PASSPORT_RATE_LIMIT_WINDOW_MS = '60000';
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
  return { status: res.status, headers: res.headers, data: await res.json() };
}

test('per-passport limiter trips on receipt creation, independently of the global limiter', async () => {
  for (let i = 0; i < 3; i++) {
    const r = await post('/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 10 });
    assert.equal(r.status, 201, `receipt ${i + 1} should succeed, got ${r.status}`);
  }
  const limited = await post('/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 10 });
  assert.equal(limited.status, 429);
  assert.equal(limited.data.error, 'rate_limited');
  assert.equal(limited.data.scope, 'per_passport', '429 must say it came from the per-passport limiter, not the global one');
  assert.equal(limited.data.passport_id, 'maya-002');
  assert.ok(typeof limited.data.retry_after_seconds === 'number');
  assert.ok(limited.headers.get('retry-after'), 'Retry-After header must be set');
});

test('a tripped passport does not block other passports (or the global limiter)', async () => {
  // Maya is already at her cap from the previous test; Jay must still work.
  const jay = await post('/api/receipts', { passport_id: 'jay-003', action: 'book', merchant: 'Shop', amount: 10 });
  assert.equal(jay.status, 201, `another passport must not be blocked, got ${jay.status}`);
  // And a verify for a third passport still passes — the global limiter
  // (100/min) has not tripped either.
  const dario = await post('/api/verify', { passport_id: 'dario-005', receipt_id: 'nope' });
  assert.equal(dario.status, 404, `verify for an untouched passport must reach the handler, got ${dario.status}`);
});

test('per-passport limiter trips on verify attempts and shares the budget with receipts', async () => {
  // Priya has used nothing yet. One receipt + two verifies = 3, the cap.
  const r = await post('/api/receipts', { passport_id: 'priya-004', action: 'book', merchant: 'Shop', amount: 10 });
  assert.equal(r.status, 201);
  for (let i = 0; i < 2; i++) {
    const v = await post('/api/verify', { passport_id: 'priya-004', receipt_id: 'nope' });
    assert.equal(v.status, 404, `verify ${i + 1} should reach the handler, got ${v.status}`);
  }
  const limited = await post('/api/verify', { passport_id: 'priya-004', receipt_id: 'nope' });
  assert.equal(limited.status, 429);
  assert.equal(limited.data.scope, 'per_passport');
});

test('requests without a passport_id are not per-passport limited', async () => {
  // Missing passport_id reaches validation (400), not a 429.
  const bad = await post('/api/verify', {});
  assert.equal(bad.status, 400);
});
