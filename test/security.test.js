'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Demo signing is OFF by default — this file asserts that default.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-sec-')), 'test.db');
delete process.env.DEMO_SIGNING;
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
async function get(p) {
  const res = await fetch(base + p);
  return { status: res.status, data: await res.json() };
}

test('demo signing is disabled by default (403)', async () => {
  const r = await post('/api/passports/maya-002/sign', { payload: 'hello' });
  assert.equal(r.status, 403);
  assert.equal(r.data.error, 'demo_signing_disabled');
  assert.ok(!('signature' in r.data));
});

test('no API response leaks a private key', async () => {
  const list = await get('/api/passports');
  assert.ok(list.data.every((p) => !('private_key' in p)), 'list must not leak private keys');
  const one = await get('/api/passports/maya-002');
  assert.ok(!('private_key' in one.data));
  const issued = await post('/api/passports', {
    holder: 'Sam', attestor: "Sam's agent", anchor_type: 'work_email', mandate_scope: 'general',
  });
  assert.equal(issued.status, 201);
  assert.ok(!('private_key' in issued.data), 'issuance must not return a private key');
  const revoked = await post(`/api/passports/${issued.data.id}/revoke`, {});
  assert.ok(!('private_key' in revoked.data));
  const receipt = await post('/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 10 });
  assert.equal(receipt.status, 201);
  assert.ok(!('private_key' in receipt.data));
  const verified = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.data.id });
  assert.equal(verified.data.verdict, 'VERIFIED');
  assert.ok(!JSON.stringify(verified.data).includes('private_key'));
});

test('mandate remaining is computed from receipts', async () => {
  const before = await get('/api/passports/maya-002');
  const spentBefore = before.data.mandate_spent;
  await post('/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 20 });
  const after = await get('/api/passports/maya-002');
  assert.equal(after.data.mandate_spent, spentBefore + 20);
  assert.equal(after.data.mandate_remaining, 220 - (spentBefore + 20));
});
