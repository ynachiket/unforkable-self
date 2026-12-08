'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Run the real server against a temp DB.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-export-')), 'test.db');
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

test('export bundles the public passport, receipts and their verification status', async () => {
  const receipt = await post('/api/receipts', {
    passport_id: 'maya-002', action: 'book',
    instruction: 'Get me the limited drop — my size only',
    merchant: 'NikeAI demo merchant', amount: 189.99,
  });
  assert.equal(receipt.status, 201);

  const ok = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.data.id });
  assert.equal(ok.data.verdict, 'VERIFIED');

  const exp = await get('/api/passports/maya-002/export');
  assert.equal(exp.status, 200);
  assert.equal(exp.data.format, 'unforkable-self-export/2');
  assert.equal(exp.data.revocations.format, 'unforkable-self-revocations/2');
  assert.ok(Array.isArray(exp.data.revocations.entries));
  assert.ok(exp.data.revocations.signature);
  assert.ok(exp.data.exported_at);

  // Public passport only — no private key anywhere in the bundle.
  assert.equal(exp.data.passport.id, 'maya-002');
  assert.ok(!('private_key' in exp.data.passport), 'export must not leak the private key');
  assert.equal(exp.data.passport.mandate_remaining, 220 - 189.99);

  assert.equal(exp.data.receipts.length, 1);
  const entry = exp.data.receipts[0];
  assert.equal(entry.id, receipt.data.id);
  assert.equal(entry.hash, receipt.data.hash);
  assert.equal(entry.signature, receipt.data.signature);
  assert.equal(entry.payload, receipt.data.payload);
  assert.equal(entry.verified_count, 1, 'the one successful verify is reflected');
  assert.equal(entry.verification.verdict, 'VERIFIED');
  assert.equal(entry.verification.reason, null);
  assert.equal(entry.verification.checks.signature, true);

  assert.deepEqual(exp.data.summary, {
    receipt_count: 1, verified: 1, failed: 0, total_verified_count: 1,
  });
});

test('export is read-only: it does not bump verified_count', async () => {
  const before = await get('/api/receipts?passport_id=maya-002');
  const countBefore = before.data[0].verified_count;
  await get('/api/passports/maya-002/export');
  await get('/api/passports/maya-002/export');
  const after = await get('/api/receipts?passport_id=maya-002');
  assert.equal(after.data[0].verified_count, countBefore, 'exporting twice must not change verified_count');
});

test('export of a passport with no receipts is an empty bundle', async () => {
  const exp = await get('/api/passports/jay-003/export');
  assert.equal(exp.status, 200);
  assert.equal(exp.data.passport.id, 'jay-003');
  assert.deepEqual(exp.data.receipts, []);
  assert.deepEqual(exp.data.summary, {
    receipt_count: 0, verified: 0, failed: 0, total_verified_count: 0,
  });
});

test('export shows FAILED verification for a revoked passport', async () => {
  const issued = await post('/api/passports', {
    holder: 'Alex', attestor: "Alex's agent", anchor_type: 'work_email',
    mandate_scope: 'general', mandate_max_amount: 100,
  });
  assert.equal(issued.status, 201);
  const id = issued.data.id;
  const receipt = await post('/api/receipts', { passport_id: id, action: 'book', merchant: 'Shop', amount: 50 });
  assert.equal(receipt.status, 201);
  const revoked = await post(`/api/passports/${id}/revoke`, {});
  assert.ok(revoked.data.revoked_at);

  const exp = await get(`/api/passports/${id}/export`);
  assert.equal(exp.status, 200);
  assert.equal(exp.data.receipts.length, 1);
  assert.equal(exp.data.receipts[0].verification.verdict, 'FAILED');
  assert.equal(exp.data.receipts[0].verification.reason, 'revoked');
  assert.equal(exp.data.summary.verified, 0);
  assert.equal(exp.data.summary.failed, 1);
  assert.ok(!('private_key' in exp.data.passport));
});

test('export of an unknown passport is 404', async () => {
  const exp = await get('/api/passports/nope-000/export');
  assert.equal(exp.status, 404);
  assert.equal(exp.data.error, 'passport_not_found');
});
