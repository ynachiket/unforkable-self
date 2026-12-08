'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const cryptoLib = require('../src/crypto');

// Key rotation: the real server issues a passport + receipt, rotates
// the key, and the old receipt must still verify — online and offline.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-rotation-')), 'test.db');
process.env.PORT = '0';
// Lift the per-passport cap so the tests measure rotation, not the limiter.
process.env.PER_PASSPORT_RATE_LIMIT_MAX = '100';
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app, db } = require('../src/server');

let server, base;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-rotation-files-'));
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
  fs.writeFileSync(file, typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2));
  return file;
}

function runCli(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [path.join(__dirname, '..', 'scripts', 'verify-receipt.js'), ...args],
      (err, stdout, stderr) => resolve({ code: err ? err.code : 0, stdout, stderr }));
  });
}

async function issuePassport(holder = 'Rita') {
  const issued = await post('/api/passports', {
    holder, attestor: `${holder}'s agent`, anchor_type: 'work_email',
    mandate_scope: 'general', mandate_max_amount: 500,
  });
  assert.equal(issued.status, 201, JSON.stringify(issued.data));
  return issued.data;
}

async function makeReceipt(passportId, amount = 120) {
  const receipt = await post('/api/receipts', {
    passport_id: passportId, action: 'book', merchant: 'Shop', amount,
  });
  assert.equal(receipt.status, 201, JSON.stringify(receipt.data));
  return receipt.data;
}

test('rotate returns a new distinct public key and never the private key', async () => {
  const passport = await issuePassport();
  const oldKey = passport.public_key;
  const rotated = await post(`/api/passports/${passport.id}/rotate`, {});
  assert.equal(rotated.status, 200, JSON.stringify(rotated.data));
  assert.ok(rotated.data.public_key && rotated.data.public_key !== oldKey, 'public key must change');
  assert.notEqual(rotated.data.fingerprint, passport.fingerprint);
  assert.ok(!('private_key' in rotated.data), 'private key must never be returned');
  assert.equal(rotated.data.key_rotation_count, 1);
  assert.ok(rotated.data.key_rotated_at, 'key_rotated_at must be set');
  assert.deepEqual(rotated.data.previous_public_keys, [oldKey], 'old key is kept, in rotation order');
  // The stored passport agrees with the rotation response.
  const fetched = (await get(`/api/passports/${passport.id}`)).data;
  assert.equal(fetched.public_key, rotated.data.public_key);
  assert.deepEqual(fetched.previous_public_keys, [oldKey]);
});

test('rotate on an unknown passport is 404', async () => {
  const res = await post('/api/passports/nope-000/rotate', {});
  assert.equal(res.status, 404);
  assert.equal(res.data.error, 'passport_not_found');
});

test('old receipt still verifies after rotation, new receipt verifies with the new key', async () => {
  const passport = await issuePassport('Rita');
  const oldReceipt = await makeReceipt(passport.id);
  const oldKey = passport.public_key;
  const oldFingerprint = passport.fingerprint;

  const rotated = await post(`/api/passports/${passport.id}/rotate`, {});
  assert.equal(rotated.status, 200);

  // Old receipt: still VERIFIED, and the response says which key did it.
  const oldCheck = await post('/api/verify', { passport_id: passport.id, receipt_id: oldReceipt.id });
  assert.equal(oldCheck.data.verdict, 'VERIFIED', JSON.stringify(oldCheck.data));
  assert.equal(oldCheck.data.verified_with_key, oldFingerprint,
    'old receipt must verify against the retired key, and say so');

  // New receipt after rotation: signed with the new key.
  const newReceipt = await makeReceipt(passport.id, 80);
  const newCheck = await post('/api/verify', { passport_id: passport.id, receipt_id: newReceipt.id });
  assert.equal(newCheck.data.verdict, 'VERIFIED', JSON.stringify(newCheck.data));
  assert.equal(newCheck.data.verified_with_key, 'current', 'new receipt must verify with the current key');
  assert.notEqual(newReceipt.signature, oldReceipt.signature);

  // The old key is no longer the passport's key.
  const fetched = (await get(`/api/passports/${passport.id}`)).data;
  assert.notEqual(fetched.public_key, oldKey);
  assert.deepEqual(fetched.previous_public_keys, [oldKey]);
});

test('tampered receipt still fails after rotation', async () => {
  const passport = await issuePassport('Rita');
  const receipt = await makeReceipt(passport.id);
  await post(`/api/passports/${passport.id}/rotate`, {});
  const tampered = await post('/api/verify', { passport_id: passport.id, receipt_id: receipt.id, amount: 999 });
  assert.equal(tampered.data.verdict, 'FAILED');
  assert.equal(tampered.data.reason, 'receipt_integrity');
});

test('a revoked passport cannot rotate', async () => {
  const passport = await issuePassport('Rita');
  const revoked = await post(`/api/passports/${passport.id}/revoke`, {});
  assert.equal(revoked.status, 200);
  const rotated = await post(`/api/passports/${passport.id}/rotate`, {});
  assert.equal(rotated.status, 409, JSON.stringify(rotated.data));
  assert.equal(rotated.data.error, 'revoked');
  assert.match(rotated.data.detail, /revoked/i);
  // And a revoked passport's receipts still fail verification.
  const receipt = await post('/api/receipts', { passport_id: passport.id, action: 'book', merchant: 'Shop', amount: 10 });
  assert.equal(receipt.status, 422, 'receipt creation on a revoked passport stays blocked');
});

test('an expired passport can rotate (renewal is separate)', async () => {
  const passport = await issuePassport('Rita');
  db.prepare('UPDATE passports SET expires_at = ? WHERE id = ?')
    .run(new Date(Date.now() - 1000).toISOString(), passport.id);
  const rotated = await post(`/api/passports/${passport.id}/rotate`, {});
  assert.equal(rotated.status, 200, JSON.stringify(rotated.data));
  assert.equal(rotated.data.key_rotation_count, 1);
});

test('a second rotation accumulates history in rotation order', async () => {
  const passport = await issuePassport('Rita');
  const key1 = passport.public_key;
  const second = (await post(`/api/passports/${passport.id}/rotate`, {})).data;
  const key2 = second.public_key;
  const third = await post(`/api/passports/${passport.id}/rotate`, {});
  assert.equal(third.status, 200);
  assert.equal(third.data.key_rotation_count, 2);
  assert.deepEqual(third.data.previous_public_keys, [key1, key2]);
  assert.notEqual(third.data.public_key, key2);
  assert.ok(third.data.key_rotated_at >= second.key_rotated_at);
});

test('export bundle carries key history and old receipts verify inside it', async () => {
  const passport = await issuePassport('Rita');
  const receipt = await makeReceipt(passport.id);
  const oldKey = passport.public_key;
  await post(`/api/passports/${passport.id}/rotate`, {});
  const bundle = (await get(`/api/passports/${passport.id}/export`)).data;
  assert.deepEqual(bundle.passport.previous_public_keys, [oldKey]);
  assert.equal(bundle.passport.key_rotation_count, 1);
  assert.ok(!('private_key' in bundle.passport), 'export must not leak the private key');
  assert.ok(!JSON.stringify(bundle).includes('PRIVATE KEY'), 'export must not leak any private key');
  const entry = bundle.receipts.find((r) => r.id === receipt.id);
  assert.equal(entry.verification.verdict, 'VERIFIED', JSON.stringify(entry.verification));
  assert.equal(entry.verification.verified_with_key, passport.fingerprint);
  assert.ok(bundle.revocations, 'revocation snapshot still present');
});

test('offline verifier verifies an old receipt with key history, fails without it', async () => {
  const passport = await issuePassport('Rita');
  const receipt = await makeReceipt(passport.id);
  const oldKey = passport.public_key;
  const oldFingerprint = passport.fingerprint;
  const rotated = (await post(`/api/passports/${passport.id}/rotate`, {})).data;
  const newKey = rotated.public_key;

  // With the passport file (which carries previous_public_keys): VERIFIED,
  // and the output reports the retired key that verified it.
  const passportFile = write('passport-rot.json', (await get(`/api/passports/${passport.id}`)).data);
  const withHistory = await runCli(['--receipt', write('receipt-rot.json', receipt), '--passport', passportFile]);
  assert.equal(withHistory.code, 0, withHistory.stderr + withHistory.stdout);
  assert.match(withHistory.stdout, /VERIFIED/);
  assert.match(withHistory.stdout, new RegExp(oldFingerprint.slice(0, 12)), 'offline output must name the previous key');

  // With only the new bare public key: the old receipt cannot verify.
  const noHistory = await runCli(['--receipt', write('receipt-rot2.json', receipt), '--public-key', newKey]);
  assert.equal(noHistory.code, 1, noHistory.stdout);
  assert.match(noHistory.stdout, /FAILED \(bad_signature\)/);

  // Same, but with the old key supplied via --previous-keys (file): VERIFIED.
  const keysFile = write('prev-keys.json', [oldKey]);
  const withFlag = await runCli(['--receipt', write('receipt-rot3.json', receipt),
    '--public-key', newKey, '--previous-keys', keysFile]);
  assert.equal(withFlag.code, 0, withFlag.stderr + withFlag.stdout);
  assert.match(withFlag.stdout, /VERIFIED/);
  assert.match(withFlag.stdout, new RegExp(oldFingerprint.slice(0, 12)));

  // --key-history alias, inline JSON array: VERIFIED too.
  const inline = await runCli(['--receipt', write('receipt-rot4.json', receipt),
    '--public-key', newKey, '--key-history', JSON.stringify([oldKey])]);
  assert.equal(inline.code, 0, inline.stderr + inline.stdout);
  assert.match(inline.stdout, /VERIFIED/);

  // A whole export bundle verifies the old receipt offline on its own.
  const bundle = (await get(`/api/passports/${passport.id}/export`)).data;
  const bundleCheck = await runCli(['--receipt', write('bundle-rot.json', bundle)]);
  assert.equal(bundleCheck.code, 0, bundleCheck.stderr + bundleCheck.stdout);
  assert.match(bundleCheck.stdout, /VERIFIED/);
});

test('offline and online agree on old and new receipts after rotation', async () => {
  const passport = await issuePassport('Rita');
  const oldReceipt = await makeReceipt(passport.id);
  await post(`/api/passports/${passport.id}/rotate`, {});
  const newReceipt = await makeReceipt(passport.id, 50);

  for (const receipt of [oldReceipt, newReceipt]) {
    const online = await post('/api/verify', { passport_id: passport.id, receipt_id: receipt.id });
    assert.equal(online.data.verdict, 'VERIFIED', JSON.stringify(online.data));
    const offline = await runCli(['--receipt', write(`receipt-agree-${receipt.id}.json`, receipt),
      '--passport', write(`passport-agree-${receipt.id}.json`, (await get(`/api/passports/${passport.id}`)).data)]);
    assert.equal(offline.code, 0, offline.stderr + offline.stdout);
    assert.match(offline.stdout, /VERIFIED/);
    // Offline names the same key the online check did.
    assert.ok(offline.stdout.includes(`verified with key: ${online.data.verified_with_key}`),
      `offline should report key ${online.data.verified_with_key}: ${offline.stdout}`);
  }
});

test('rotating does not change the passport id, holder or mandate', async () => {
  const passport = await issuePassport('Rita');
  const rotated = (await post(`/api/passports/${passport.id}/rotate`, {})).data;
  assert.equal(rotated.id, passport.id);
  assert.equal(rotated.holder, passport.holder);
  assert.equal(rotated.mandate_max_amount, passport.mandate_max_amount);
  assert.equal(rotated.passport_no, passport.passport_no);
});
