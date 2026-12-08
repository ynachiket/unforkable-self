'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Run the real server against a temp DB.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-test-')), 'test.db');
process.env.PORT = '0';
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

test('health + seeded personas', async () => {
  const h = await get('/api/health');
  assert.equal(h.status, 200);
  assert.equal(h.data.passports, 4);
  const list = await get('/api/passports');
  assert.equal(list.data.map((p) => p.id).join(','), 'maya-002,jay-003,priya-004,dario-005');
  assert.ok(!('private_key' in list.data[0]), 'private keys must not leak in list');
});

test('full flow: receipt → verify → tamper → revoke', async () => {
  const receipt = await post('/api/receipts', {
    passport_id: 'maya-002', action: 'book', instruction: 'Get me the limited drop — my size only',
    merchant: 'NikeAI demo merchant', amount: 189.99,
  });
  assert.equal(receipt.status, 201);
  assert.equal(receipt.data.hash.length, 64);

  const ok = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.data.id });
  assert.equal(ok.data.verdict, 'VERIFIED');
  assert.ok(ok.data.elapsed_ms < 100, `verify took ${ok.data.elapsed_ms}ms`);

  const tampered = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.data.id, amount: 999 });
  assert.equal(tampered.data.verdict, 'FAILED');
  assert.equal(tampered.data.reason, 'receipt_integrity');

  const over = await post('/api/receipts', { passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 999 });
  assert.equal(over.status, 422);
  assert.equal(over.data.error, 'mandate_exceeded');
});

test('issue → verify → revoke → verify fails', async () => {
  const issued = await post('/api/passports', {
    holder: 'Alex', attestor: "Alex's agent", anchor_type: 'work_email',
    mandate_scope: 'general', mandate_max_amount: 100,
  });
  assert.equal(issued.status, 201);
  assert.ok(!('private_key' in issued.data), 'private keys must never be returned, even at issuance');
  assert.equal(issued.data.mandate_remaining, 100);
  assert.equal(issued.data.revoked, false);
  const id = issued.data.id;

  const receipt = await post('/api/receipts', { passport_id: id, action: 'book', merchant: 'Shop', amount: 50 });
  assert.equal(receipt.status, 201);
  const ok = await post('/api/verify', { passport_id: id, receipt_id: receipt.data.id });
  assert.equal(ok.data.verdict, 'VERIFIED');

  const revoked = await post(`/api/passports/${id}/revoke`, {});
  assert.ok(revoked.data.revoked_at);
  const after = await post('/api/verify', { passport_id: id, receipt_id: receipt.data.id });
  assert.equal(after.data.verdict, 'FAILED');
  assert.equal(after.data.reason, 'revoked');
});
