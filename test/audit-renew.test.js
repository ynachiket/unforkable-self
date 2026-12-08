'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-audit-')), 'test.db');
process.env.PORT = '0';
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app, db } = require('../src/server');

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

test('audit trail records verify attempts, receipt verified_count only on success', async () => {
  const empty = await get('/api/audit');
  assert.equal(empty.data.total, 0);

  const receipt = await post('/api/receipts', {
    passport_id: 'maya-002', action: 'book', instruction: 'demo', merchant: 'Shop', amount: 100,
  });
  assert.equal(receipt.status, 201);

  const ok = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.data.id });
  assert.equal(ok.data.verdict, 'VERIFIED');

  const tampered = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.data.id, amount: 999 });
  assert.equal(tampered.data.verdict, 'FAILED');
  assert.equal(tampered.data.reason, 'receipt_integrity');

  const audit = await get('/api/audit');
  assert.equal(audit.data.total, 2);
  assert.equal(audit.data.verified, 1);
  assert.equal(audit.data.failed, 1);
  assert.equal(audit.data.attempts[0].verdict, 'FAILED'); // most recent first
  assert.equal(audit.data.attempts[0].reason, 'receipt_integrity');
  assert.equal(audit.data.attempts[1].verdict, 'VERIFIED');
  assert.ok(!('payload' in audit.data.attempts[0]), 'audit must not store payloads');

  const after = await get(`/api/receipts/${receipt.data.id}`);
  assert.equal(after.data.verified_count, 1, 'tamper attempt must not bump verified_count');

  const health = await get('/api/health');
  assert.equal(health.data.audit_attempts, 2);
});

test('audit logs failed lookups too', async () => {
  const before = (await get('/api/audit')).data.total;
  const missing = await post('/api/verify', { passport_id: 'nope', receipt_id: 'nope' });
  assert.equal(missing.status, 404);
  assert.equal(missing.data.reason, 'passport_not_found');
  const after = await get('/api/audit');
  assert.equal(after.data.total, before + 1);
  assert.equal(after.data.attempts[0].reason, 'passport_not_found');
});

test('renew extends expiry, rejects revoked / bad input / missing', async () => {
  const issued = await post('/api/passports', {
    holder: 'Renew Test', attestor: "Renew's agent", anchor_type: 'work_email',
    mandate_scope: 'general', expires_days: 30,
  });
  assert.equal(issued.status, 201);
  const id = issued.data.id;
  const oldExpiry = issued.data.expires_at;

  const renewed = await post(`/api/passports/${id}/renew`, { expires_days: 365 });
  assert.equal(renewed.status, 200);
  assert.ok(new Date(renewed.data.expires_at) > new Date(oldExpiry));

  const byDate = await post(`/api/passports/${id}/renew`, { expires_at: new Date(Date.now() + 720 * 86400000).toISOString() });
  assert.equal(byDate.status, 200);
  assert.ok(new Date(byDate.data.expires_at) > new Date(renewed.data.expires_at));

  const bad = await post(`/api/passports/${id}/renew`, { expires_days: 0 });
  assert.equal(bad.status, 400);
  const past = await post(`/api/passports/${id}/renew`, { expires_at: '2000-01-01T00:00:00.000Z' });
  assert.equal(past.status, 400);
  const empty = await post(`/api/passports/${id}/renew`, {});
  assert.equal(empty.status, 400);
  const missing = await post('/api/passports/nope/renew', { expires_days: 365 });
  assert.equal(missing.status, 404);

  // An expired passport can be renewed back to life.
  db.prepare('UPDATE passports SET expires_at = ? WHERE id = ?')
    .run(new Date(Date.now() - 86400000).toISOString(), id);
  const receipt = await post('/api/receipts', { passport_id: id, action: 'book', merchant: 'Shop', amount: 10 });
  assert.equal(receipt.status, 422); // expired blocks receipts
  const revived = await post(`/api/passports/${id}/renew`, { expires_days: 365 });
  assert.equal(revived.status, 200);
  const receipt2 = await post('/api/receipts', { passport_id: id, action: 'book', merchant: 'Shop', amount: 10 });
  assert.equal(receipt2.status, 201);

  // A revoked passport cannot be renewed.
  await post(`/api/passports/${id}/revoke`, {});
  const revoked = await post(`/api/passports/${id}/renew`, { expires_days: 365 });
  assert.equal(revoked.status, 422);
  assert.equal(revoked.data.error, 'revoked');
});
