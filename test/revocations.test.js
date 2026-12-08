'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

// Run the real server against a temp DB.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-revocations-')), 'test.db');
process.env.PORT = '0';
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app } = require('../src/server');
const cryptoLib = require('../src/crypto');
const { verifyRevocationList, isRevokedInList } = require('../src/revocations');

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

test('revocation list starts empty and its signature verifies', async () => {
  const list = await get('/api/revocations');
  assert.equal(list.status, 200);
  assert.equal(list.data.format, 'unforkable-self-revocations/2');
  assert.deepEqual(list.data.entries, []);
  assert.equal(list.data.count, 0);
  assert.ok(list.data.issued_at);
  assert.ok(list.data.public_key);
  assert.ok(list.data.signature);
  assert.deepEqual(verifyRevocationList(list.data, cryptoLib), { valid: true });
});

test('revoking a passport puts it on the signed list', async () => {
  const receipt = await post('/api/receipts', {
    passport_id: 'maya-002', action: 'book',
    instruction: 'Get me the limited drop — my size only',
    merchant: 'NikeAI demo merchant', amount: 189.99,
  });
  assert.equal(receipt.status, 201);

  const revoked = await post('/api/passports/maya-002/revoke', {});
  assert.ok(revoked.data.revoked_at);

  const list = await get('/api/revocations');
  assert.equal(list.data.count, 1);
  assert.equal(list.data.entries[0].passport_id, 'maya-002');
  assert.equal(list.data.entries[0].revoked_at, revoked.data.revoked_at);
  assert.deepEqual(verifyRevocationList(list.data, cryptoLib), { valid: true });
  assert.ok(isRevokedInList(list.data, 'maya-002'));
  assert.equal(isRevokedInList(list.data, 'jay-003'), null);

  // Export v2 carries the same signed list.
  const exp = await get('/api/passports/maya-002/export');
  assert.equal(exp.data.format, 'unforkable-self-export/2');
  assert.equal(exp.data.revocations.count, 1);
  assert.equal(exp.data.revocations.entries[0].passport_id, 'maya-002');
  assert.deepEqual(verifyRevocationList(exp.data.revocations, cryptoLib), { valid: true });
  return { receiptId: receipt.data.id, list: list.data };
});

test('a tampered revocation list fails signature verification', async () => {
  const list = await get('/api/revocations');
  const tampered = { ...list.data, entries: [{ passport_id: 'jay-003', revoked_at: '2026-12-07T00:00:00.000Z' }] };
  const check = verifyRevocationList(tampered, cryptoLib);
  assert.equal(check.valid, false);
  assert.equal(check.reason, 'revocation_list_integrity');

  const wrongKey = { ...list.data, public_key: cryptoLib.generateKeypair().publicKeyPem };
  assert.equal(verifyRevocationList(wrongKey, cryptoLib).valid, false);
});

test('offline verifier honours a fresh revocation list even with a stale passport', async () => {
  // Jay is NOT revoked. Create + verify a receipt for him offline with a
  // fresh list: passes. Then revoke him, fetch a fresh list, and verify
  // the SAME receipt with the SAME (now stale) passport JSON: fails revoked.
  const receipt = await post('/api/receipts', {
    passport_id: 'jay-003', action: 'book',
    instruction: 'Concert tickets for the group', merchant: 'Ticket shop', amount: 150,
  });
  assert.equal(receipt.status, 201);
  const passport = await get('/api/passports/jay-003');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-offline-rev-'));
  const receiptFile = path.join(dir, 'receipt.json');
  const passportFile = path.join(dir, 'passport.json');
  const listFile = path.join(dir, 'revocations.json');
  fs.writeFileSync(receiptFile, JSON.stringify(receipt.data));
  fs.writeFileSync(passportFile, JSON.stringify(passport.data));

  const freshList = await get('/api/revocations');
  fs.writeFileSync(listFile, JSON.stringify(freshList.data));
  const run = (args) => {
    try {
      return { code: 0, out: execFileSync('node', ['scripts/verify-receipt.js', ...args, '--json'], { cwd: process.cwd(), encoding: 'utf8' }) };
    } catch (e) {
      return { code: e.status, out: e.stdout || '' };
    }
  };
  const before = run(['--receipt', receiptFile, '--passport', passportFile, '--revocations', listFile]);
  assert.equal(before.code, 0, before.out);
  assert.equal(JSON.parse(before.out).verdict, 'VERIFIED');

  const revoked = await post('/api/passports/jay-003/revoke', {});
  assert.ok(revoked.data.revoked_at);
  const newList = await get('/api/revocations');
  fs.writeFileSync(listFile, JSON.stringify(newList.data));

  // Stale passport JSON (revoked_at still null) + fresh list → revoked.
  const after = run(['--receipt', receiptFile, '--passport', passportFile, '--revocations', listFile]);
  assert.equal(after.code, 1, after.out);
  const parsed = JSON.parse(after.out);
  assert.equal(parsed.results[0].verdict, 'FAILED');
  assert.equal(parsed.results[0].reason, 'revoked');

  // Tampered list → revocation_list_integrity, not a silent pass.
  const tampered = { ...newList.data, entries: [] };
  fs.writeFileSync(listFile, JSON.stringify(tampered));
  const bad = run(['--receipt', receiptFile, '--passport', passportFile, '--revocations', listFile]);
  assert.equal(bad.code, 1, bad.out);
  assert.equal(JSON.parse(bad.out).results[0].reason, 'revocation_list_integrity');
});
