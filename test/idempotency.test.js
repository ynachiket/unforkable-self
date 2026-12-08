'use strict';
// PRODUCTION.md step 4 — idempotent receipt creation.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-idem-')), 'test.db');
process.env.PORT = '0';
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
process.env.RATE_LIMIT_MAX = '1000';
process.env.PER_PASSPORT_RATE_LIMIT_MAX = '1000';
delete process.env.API_KEYS;
const { app, db } = require('../src/server');
const idempotency = require('../src/idempotency');

let server, base;
test.before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => { server.close(); delete process.env.API_KEYS; });

async function post(p, body, headers = {}) {
  const res = await fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
  return { status: res.status, headers: res.headers, data: await res.json() };
}
async function get(p) {
  const res = await fetch(base + p);
  return { status: res.status, data: await res.json() };
}
const receiptCount = (passportId) => db.prepare('SELECT COUNT(*) AS n FROM receipts WHERE passport_id = ?').get(passportId).n;
const order = (extra = {}) => ({ passport_id: 'maya-002', action: 'pay', instruction: 'trainers', merchant: 'Shop', amount: 120, ...extra });

test('duplicate Idempotency-Key header with the same request returns the original receipt', async () => {
  const before = receiptCount('maya-002');
  const first = await post('/api/receipts', order(), { 'Idempotency-Key': 'order-1001' });
  assert.equal(first.status, 201);
  assert.equal(first.headers.get('idempotent-replayed'), null);

  const retry = await post('/api/receipts', order(), { 'Idempotency-Key': 'order-1001' });
  assert.equal(retry.status, 200);
  assert.equal(retry.headers.get('idempotent-replayed'), 'true');
  assert.equal(retry.data.id, first.data.id, 'same receipt ID');
  assert.equal(retry.data.signature, first.data.signature, 'nothing re-signed');
  assert.deepEqual(retry.data, first.data);
  assert.equal(receiptCount('maya-002'), before + 1, 'exactly one receipt stored');

  // No second charge: mandate spend counts the receipt once.
  const passport = await get('/api/passports/maya-002');
  assert.equal(passport.data.mandate_spent, 120);
});

test('idempotency_key body field works the same as the header', async () => {
  const first = await post('/api/receipts', order({ amount: 90, idempotency_key: 'body-key-1' }));
  assert.equal(first.status, 201);
  const retry = await post('/api/receipts', order({ amount: 90, idempotency_key: 'body-key-1' }));
  assert.equal(retry.status, 200);
  assert.equal(retry.data.id, first.data.id);
  assert.equal(retry.headers.get('idempotent-replayed'), 'true');
  // Header + body with the same value is the same key.
  const both = await post('/api/receipts', order({ amount: 90, idempotency_key: 'body-key-1' }), { 'Idempotency-Key': 'body-key-1' });
  assert.equal(both.data.id, first.data.id);
  // Key order in the JSON body doesn't matter.
  const reordered = await post('/api/receipts', { amount: 90, merchant: 'Shop', instruction: 'trainers', action: 'pay', passport_id: 'maya-002', idempotency_key: 'body-key-1' });
  assert.equal(reordered.status, 200);
  assert.equal(reordered.data.id, first.data.id);
  assert.equal(receiptCount('maya-002'), 2);
});

test('same key with a different request returns 409 idempotency_key_conflict', async () => {
  const first = await post('/api/receipts', order({ passport_id: 'dario-005', amount: 50 }), { 'Idempotency-Key': 'conflict-1' });
  assert.equal(first.status, 201);
  const before = receiptCount('dario-005');

  const changed = await post('/api/receipts', order({ passport_id: 'dario-005', amount: 51 }), { 'Idempotency-Key': 'conflict-1' });
  assert.equal(changed.status, 409);
  assert.equal(changed.data.error, 'idempotency_key_conflict');
  assert.equal(changed.data.receipt_id, first.data.id);

  const otherMerchant = await post('/api/receipts', order({ passport_id: 'dario-005', amount: 50, merchant: 'Other' }), { 'Idempotency-Key': 'conflict-1' });
  assert.equal(otherMerchant.status, 409);
  assert.equal(receiptCount('dario-005'), before, 'no receipt created on conflict');
});

test('no key → every request creates a new receipt with a unique ID', async () => {
  const a = await post('/api/receipts', order({ passport_id: 'dario-005', amount: 10 }));
  const b = await post('/api/receipts', order({ passport_id: 'dario-005', amount: 10 }));
  assert.equal(a.status, 201);
  assert.equal(b.status, 201);
  assert.notEqual(a.data.id, b.data.id);
});

test('invalid or mismatched keys are rejected with 400', async () => {
  const mismatch = await post('/api/receipts', order({ idempotency_key: 'a' }), { 'Idempotency-Key': 'b' });
  assert.equal(mismatch.status, 400);
  const spaces = await post('/api/receipts', order({ idempotency_key: 'has space' }));
  assert.equal(spaces.status, 400);
  const tooLong = await post('/api/receipts', order({ idempotency_key: 'x'.repeat(256) }));
  assert.equal(tooLong.status, 400);
  const notString = await post('/api/receipts', order({ idempotency_key: 42 }));
  assert.equal(notString.status, 400);
});

test('failed requests store no key; a fixed retry with the same key succeeds', async () => {
  const over = await post('/api/receipts', order({ passport_id: 'jay-003', amount: 9999 }), { 'Idempotency-Key': 'fix-me' });
  assert.equal(over.status, 422);
  const fixed = await post('/api/receipts', order({ passport_id: 'jay-003', amount: 20 }), { 'Idempotency-Key': 'fix-me' });
  assert.equal(fixed.status, 201);
});

test('keys are stored with request hash + receipt id, expire after 24h, and are scoped per API key', async () => {
  const row = db.prepare("SELECT * FROM idempotency_keys WHERE idem_key = 'order-1001'").get();
  assert.ok(row);
  assert.match(row.request_hash, /^[0-9a-f]{64}$/);
  assert.match(row.receipt_id, /^RCP-/);
  const ttl = new Date(row.expires_at) - new Date(row.created_at);
  assert.equal(ttl, 24 * 60 * 60 * 1000);

  // Expired key → treated as absent: a new receipt is created.
  db.prepare("UPDATE idempotency_keys SET expires_at = ? WHERE idem_key = 'order-1001'").run(new Date(Date.now() - 1000).toISOString());
  assert.equal(idempotency.lookup(db, 'public', 'order-1001'), null);
  const fresh = await post('/api/receipts', order({ passport_id: 'dario-005', amount: 5 }), { 'Idempotency-Key': 'order-1001' });
  assert.equal(fresh.status, 201);
  assert.notEqual(fresh.data.id, row.receipt_id);

  // Per-caller scope: two API keys can use the same idempotency key independently.
  process.env.API_KEYS = 'tenant-a-key,tenant-b-key';
  const a = await post('/api/receipts', order({ passport_id: 'dario-005', amount: 7 }), { 'X-API-Key': 'tenant-a-key', 'Idempotency-Key': 'shared' });
  const b = await post('/api/receipts', order({ passport_id: 'dario-005', amount: 8 }), { 'X-API-Key': 'tenant-b-key', 'Idempotency-Key': 'shared' });
  assert.equal(a.status, 201);
  assert.equal(b.status, 201, 'different caller, same key → no conflict');
  assert.notEqual(a.data.id, b.data.id);
  const scopes = db.prepare("SELECT scope FROM idempotency_keys WHERE idem_key = 'shared'").all().map((r) => r.scope);
  assert.equal(scopes.length, 2);
  for (const s of scopes) assert.ok(!s.includes('tenant-'), 'API key itself is never stored');
  delete process.env.API_KEYS;
});

test('requestHash ignores the idempotency key and treats absent/null alike', () => {
  const base = { passport_id: 'p', action: 'pay', merchant: 'm', amount: 1 };
  assert.equal(idempotency.requestHash(base), idempotency.requestHash({ ...base, idempotency_key: 'k', booking_ref: null }));
  assert.notEqual(idempotency.requestHash(base), idempotency.requestHash({ ...base, amount: 2 }));
});
