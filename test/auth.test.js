'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Auth is read from process.env.API_KEYS on every request, so one server
// instance can be toggled between open and keyed mode in these tests.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-auth-')), 'test.db');
delete process.env.API_KEYS;
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app } = require('../src/server');

let server, base;
test.before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());
test.afterEach(() => { delete process.env.API_KEYS; });

async function post(p, body, key) {
  const headers = { 'Content-Type': 'application/json' };
  if (key !== undefined) headers['X-API-Key'] = key;
  const res = await fetch(base + p, { method: 'POST', headers, body: JSON.stringify(body) });
  return { status: res.status, data: await res.json() };
}
async function get(p, key) {
  const headers = {};
  if (key !== undefined) headers['X-API-Key'] = key;
  const res = await fetch(base + p, { headers });
  return { status: res.status, data: await res.json() };
}
async function makeReceipt() {
  const r = await post('/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 10 });
  assert.equal(r.status, 201);
  return r.data.id;
}

test('no key configured: POST routes stay open, health says auth off', async () => {
  delete process.env.API_KEYS;
  const h = await get('/api/health');
  assert.equal(h.data.auth_enabled, false);
  const id = await makeReceipt();
  const ok = await post('/api/verify', { passport_id: 'maya-002', receipt_id: id });
  assert.equal(ok.data.verdict, 'VERIFIED');
});

test('empty API_KEYS is treated as unset (open)', async () => {
  process.env.API_KEYS = '  ,  ';
  const h = await get('/api/health');
  assert.equal(h.data.auth_enabled, false);
  const ok = await post('/api/verify', { passport_id: 'maya-002', receipt_id: await makeReceipt() });
  assert.equal(ok.data.verdict, 'VERIFIED');
});

test('key configured: missing key is 401 missing_api_key on every POST route', async () => {
  process.env.API_KEYS = 'test-key-123';
  const h = await get('/api/health');
  assert.equal(h.data.auth_enabled, true);
  for (const [p, body] of [
    ['/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 10 }],
    ['/api/verify', { passport_id: 'maya-002' }],
    ['/api/passports', { holder: 'Alex', attestor: "Alex's agent", anchor_type: 'work_email', mandate_scope: 'general' }],
    ['/api/passports/maya-002/revoke', {}],
    ['/api/passports/maya-002/sign', { payload: 'hello' }],
  ]) {
    const r = await post(p, body);
    assert.equal(r.status, 401, `${p} should be 401 without a key`);
    assert.equal(r.data.error, 'missing_api_key');
  }
});

test('key configured: wrong key is 403 invalid_api_key', async () => {
  process.env.API_KEYS = 'test-key-123';
  const r = await post('/api/verify', { passport_id: 'maya-002' }, 'not-the-key');
  assert.equal(r.status, 403);
  assert.equal(r.data.error, 'invalid_api_key');
  const receipt = await post('/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 10 }, 'wrong');
  assert.equal(receipt.status, 403);
});

test('key configured: correct key works, second key in the list also works', async () => {
  process.env.API_KEYS = 'test-key-123,second-key-456';
  const receipt = await post('/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 10 }, 'second-key-456');
  assert.equal(receipt.status, 201);
  const ok = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.data.id }, 'test-key-123');
  assert.equal(ok.data.verdict, 'VERIFIED');
  const issued = await post('/api/passports', { holder: 'Alex', attestor: "Alex's agent", anchor_type: 'work_email', mandate_scope: 'general' }, 'test-key-123');
  assert.equal(issued.status, 201);
  const revoked = await post(`/api/passports/${issued.data.id}/revoke`, {}, 'test-key-123');
  assert.ok(revoked.data.revoked_at);
});

test('key configured: GET routes stay public', async () => {
  process.env.API_KEYS = 'test-key-123';
  const list = await get('/api/passports');
  assert.equal(list.status, 200);
  // An earlier test in this file issued an extra passport, so assert the
  // four seeded personas are present rather than an exact count.
  assert.deepEqual(list.data.map((p) => p.id).slice(0, 4), ['maya-002', 'jay-003', 'priya-004', 'dario-005']);
  const one = await get('/api/passports/maya-002');
  assert.equal(one.status, 200);
  const health = await get('/api/health');
  assert.equal(health.status, 200);
});
