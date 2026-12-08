'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const crypto = require('node:crypto');

// Offline verifier: the real server issues receipts against a temp DB,
// then scripts/verify-receipt.js checks them with no server involved.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-offline-')), 'test.db');
process.env.PORT = '0';
// This file issues many receipts for maya-002; lift the per-passport cap
// so the tests measure the verifier, not the rate limiter.
process.env.PER_PASSPORT_RATE_LIMIT_MAX = '100';
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app, db } = require('../src/server');
const cryptoLib = require('../src/crypto');

let server, base;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-offline-files-'));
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

function write(name, obj) {
  const file = path.join(tmp, name);
  fs.writeFileSync(file, JSON.stringify(obj, null, 2));
  return file;
}

// Runs the CLI as a subprocess; resolves with { code, stdout, stderr }.
function runCli(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [path.join(__dirname, '..', 'scripts', 'verify-receipt.js'), ...args],
      (err, stdout, stderr) => resolve({ code: err ? err.code : 0, stdout, stderr }));
  });
}

async function mayaReceipt() {
  const receipt = await post('/api/receipts', {
    passport_id: 'maya-002', action: 'book',
    instruction: 'Get me the limited drop — my size only',
    merchant: 'NikeAI demo merchant', amount: 189.99,
  });
  assert.equal(receipt.status, 201);
  const passport = (await get('/api/passports/maya-002')).data;
  const bundle = (await get('/api/passports/maya-002/export')).data;
  return { receipt: receipt.data, passport, bundle };
}

test('a real server receipt verifies offline with receipt + passport files', async () => {
  const { receipt, passport } = await mayaReceipt();
  const r = await runCli(['--receipt', write('receipt.json', receipt), '--passport', write('passport.json', passport)]);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /VERIFIED/);
  assert.match(r.stdout, new RegExp(receipt.id));
});

test('the same receipt verifies offline from the export bundle alone', async () => {
  const { bundle } = await mayaReceipt();
  const r = await runCli(['--receipt', write('bundle.json', bundle)]);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /VERIFIED/);
});

test('offline and POST /api/verify agree on the same receipt', async () => {
  const { receipt, passport } = await mayaReceipt();
  const online = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.id });
  assert.equal(online.data.verdict, 'VERIFIED');
  const offline = await runCli(['--receipt', write('receipt-agree.json', receipt), '--passport', write('passport-agree.json', passport)]);
  assert.equal(offline.code, 0, offline.stderr + offline.stdout);
  assert.match(offline.stdout, /VERIFIED/);
});

test('a receipt verifies offline with only a bare public key', async () => {
  const { receipt, passport } = await mayaReceipt();
  const r = await runCli(['--receipt', write('receipt-key.json', receipt), '--public-key', passport.public_key]);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /VERIFIED/);
  assert.match(r.stdout, /expiry=skipped/, 'without a passport, expiry must be reported skipped, not passed');
});

test('a bare public key also works as base64 DER and as hex DER', async () => {
  const { receipt, passport } = await mayaReceipt();
  const der = crypto.createPublicKey(passport.public_key).export({ type: 'spki', format: 'der' });
  const receiptFile = write('receipt-der.json', receipt);
  const b64 = await runCli(['--receipt', receiptFile, '--public-key', der.toString('base64')]);
  assert.equal(b64.code, 0, b64.stderr + b64.stdout);
  const hex = await runCli(['--receipt', receiptFile, '--public-key', der.toString('hex')]);
  assert.equal(hex.code, 0, hex.stderr + hex.stdout);
});

test('tampered amount fails offline with receipt_integrity — and online agrees', async () => {
  const { receipt, passport } = await mayaReceipt();
  const tampered = { ...receipt, amount: 999 };
  const r = await runCli(['--receipt', write('receipt-tampered.json', tampered), '--passport', write('passport-tampered.json', passport)]);
  assert.equal(r.code, 1, r.stdout);
  assert.match(r.stdout, /FAILED \(receipt_integrity\)/);
  const online = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.id, amount: 999 });
  assert.equal(online.data.verdict, 'FAILED');
  assert.equal(online.data.reason, 'receipt_integrity');
});

test('wrong public key fails offline with bad_signature', async () => {
  const { receipt } = await mayaReceipt();
  const { publicKeyPem } = cryptoLib.generateKeypair();
  const r = await runCli(['--receipt', write('receipt-wrongkey.json', receipt), '--public-key', publicKeyPem]);
  assert.equal(r.code, 1, r.stdout);
  assert.match(r.stdout, /FAILED \(bad_signature\)/);
});

test('amount over the mandate fails offline with mandate_exceeded', async () => {
  const { receipt, passport } = await mayaReceipt();
  // Maya's receipt is $189.99; a $100 mandate cap must reject it.
  const r = await runCli(['--receipt', write('receipt-mandate.json', receipt),
    '--passport', write('passport-mandate.json', passport), '--mandate', '100']);
  assert.equal(r.code, 1, r.stdout);
  assert.match(r.stdout, /FAILED \(mandate_exceeded\)/);
});

test('expired passport fails offline with expired', async () => {
  const issued = await post('/api/passports', {
    holder: 'Alex', attestor: "Alex's agent", anchor_type: 'work_email',
    mandate_scope: 'general', mandate_max_amount: 100,
  });
  assert.equal(issued.status, 201);
  const id = issued.data.id;
  const receipt = await post('/api/receipts', { passport_id: id, action: 'book', merchant: 'Shop', amount: 50 });
  assert.equal(receipt.status, 201);
  // Expire the passport after the receipt was issued — issuance blocks
  // expired passports, so the expiry has to be set directly.
  db.prepare('UPDATE passports SET expires_at = ? WHERE id = ?')
    .run(new Date(Date.now() - 1000).toISOString(), id);
  const passport = (await get(`/api/passports/${id}`)).data;
  const r = await runCli(['--receipt', write('receipt-expired.json', receipt.data),
    '--passport', write('passport-expired.json', passport)]);
  assert.equal(r.code, 1, r.stdout);
  assert.match(r.stdout, /FAILED \(expired\)/);
});

test('a bundle with one tampered receipt fails, and --receipt-id picks one receipt', async () => {
  const { bundle } = await mayaReceipt();
  const tamperedBundle = JSON.parse(JSON.stringify(bundle));
  tamperedBundle.receipts[0].amount = 999;
  const bad = await runCli(['--receipt', write('bundle-tampered.json', tamperedBundle)]);
  assert.equal(bad.code, 1, bad.stdout);
  assert.match(bad.stdout, /FAILED \(receipt_integrity\)/);

  const good = await runCli(['--receipt', write('bundle-good.json', bundle),
    '--receipt-id', bundle.receipts[0].id]);
  assert.equal(good.code, 0, good.stderr + good.stdout);
  assert.match(good.stdout, /VERIFIED/);
});

test('the CLI refuses private keys and bad input with exit 2', async () => {
  const { receipt, passport } = await mayaReceipt();
  const { privateKeyPem } = cryptoLib.generateKeypair();
  const refusesKey = await runCli(['--receipt', write('receipt-priv.json', receipt), '--public-key', privateKeyPem]);
  assert.equal(refusesKey.code, 2);
  assert.match(refusesKey.stderr, /private key/i);

  const passportWithKey = { ...passport, private_key: privateKeyPem };
  const refusesFile = await runCli(['--receipt', write('receipt-priv2.json', receipt),
    '--passport', write('passport-priv.json', passportWithKey)]);
  assert.equal(refusesFile.code, 2);

  const missing = await runCli(['--receipt', path.join(tmp, 'does-not-exist.json'), '--public-key', passport.public_key]);
  assert.equal(missing.code, 2);
  assert.match(missing.stderr, /cannot read receipt/);
});
