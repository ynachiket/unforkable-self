'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');

// Run the real server against a temp DB.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-alpha-')), 'test.db');
process.env.PORT = '0';
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app, db } = require('../src/server');
const cryptoLib = require('../src/crypto');
const { ALPHA_BOOKING_REF, ALPHA_COUNT, ALPHA_CYCLE, ALPHA_MERCHANT, ALPHA_TRAVELLERS, seedAlpha } = require('../src/alpha');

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

test('alpha seed: 10 travellers, alpha-flagged, idempotent, demo personas untouched', async () => {
  const first = seedAlpha(db, cryptoLib);
  assert.equal(first.created.length, ALPHA_COUNT, `expected ${ALPHA_COUNT} created, got ${first.created.length}`);
  assert.deepEqual(first.skipped, []);

  const second = seedAlpha(db, cryptoLib);
  assert.deepEqual(second.created, [], 're-running the seed must not duplicate travellers');
  assert.equal(second.skipped.length, ALPHA_COUNT);

  const demo = db.prepare("SELECT * FROM passports WHERE cohort = 'demo' ORDER BY passport_no").all();
  assert.deepEqual(demo.map((p) => p.id), ['maya-002', 'jay-003', 'priya-004', 'dario-005']);

  const alpha = db.prepare("SELECT * FROM passports WHERE cohort = 'alpha' ORDER BY passport_no").all();
  assert.equal(alpha.length, ALPHA_COUNT);
  assert.deepEqual(alpha.map((p) => p.id), ALPHA_TRAVELLERS.map((t) => t.id));
  for (const row of alpha) {
    assert.equal(row.holder, `Alpha Traveller ${row.passport_no.slice(1)} (test)`);
    assert.equal(row.mandate_max_amount, 1500);
    assert.equal(row.mandate_scope, 'hotel-stay<=1500-nuitee-sandbox');
    assert.ok(!row.revoked_at);
  }
  // Every traveller has their own key — no shared fingerprints.
  const fingerprints = new Set(alpha.map((p) => p.fingerprint));
  assert.equal(fingerprints.size, ALPHA_COUNT, 'each alpha traveller must have a distinct keypair');

  const health = await get('/api/health');
  assert.equal(health.data.passports, 4 + ALPHA_COUNT);
});

test('alpha travellers are excluded from the default listing unless requested', async () => {
  seedAlpha(db, cryptoLib);
  const def = await get('/api/passports');
  assert.equal(def.data.length, 4);
  assert.ok(def.data.every((p) => p.cohort === 'demo'));
  assert.ok(!('private_key' in def.data[0]), 'private keys must not leak in list');

  const alpha = await get('/api/passports?cohort=alpha');
  assert.equal(alpha.data.length, ALPHA_COUNT);
  assert.ok(alpha.data.every((p) => p.cohort === 'alpha'));

  const all = await get('/api/passports?cohort=all');
  assert.equal(all.data.length, 4 + ALPHA_COUNT);
});

test('booking cycle: book → pay → modify → cancel all verify; tampering one fails', async () => {
  seedAlpha(db, cryptoLib);
  const receipts = {};
  for (const step of ALPHA_CYCLE) {
    const r = await post('/api/receipts', {
      passport_id: 'alpha-01', action: step.action, instruction: step.instruction,
      merchant: ALPHA_MERCHANT, amount: step.amount, booking_ref: ALPHA_BOOKING_REF,
    });
    assert.equal(r.status, 201, `${step.action}: ${JSON.stringify(r.data)}`);
    assert.equal(r.data.booking_ref, ALPHA_BOOKING_REF);
    // booking_ref is sealed into the payload: it is part of what is signed.
    assert.ok(r.data.payload.endsWith(`|${ALPHA_BOOKING_REF}`), 'payload must end with the booking_ref');
    receipts[step.action] = r.data;
  }

  for (const step of ALPHA_CYCLE) {
    const v = await post('/api/verify', { passport_id: 'alpha-01', receipt_id: receipts[step.action].id });
    assert.equal(v.data.verdict, 'VERIFIED', `${step.action}: ${JSON.stringify(v.data)}`);
    assert.ok(v.data.elapsed_ms < 100, `${step.action} verify took ${v.data.elapsed_ms}ms`);
  }

  // Tamper the cancel receipt — changed amount must fail on receipt integrity.
  const tampered = await post('/api/verify', {
    passport_id: 'alpha-01', receipt_id: receipts.cancel.id, amount: 999,
  });
  assert.equal(tampered.data.verdict, 'FAILED');
  assert.equal(tampered.data.reason, 'receipt_integrity');

  // The tamper attempt does not bump verified_count.
  const book = await get(`/api/receipts/${receipts.book.id}`);
  assert.equal(book.data.verified_count, 1);

  // All four receipts share the one booking_ref.
  const list = await get('/api/receipts?passport_id=alpha-01');
  assert.equal(list.data.length, 4);
  assert.ok(list.data.every((r) => r.booking_ref === ALPHA_BOOKING_REF));
});

test('legacy receipts without booking_ref still verify (backwards-compatible payload)', async () => {
  const receipt = await post('/api/receipts', {
    passport_id: 'maya-002', action: 'book',
    instruction: 'Get me the limited drop — my size only',
    merchant: 'NikeAI demo merchant', amount: 189.99,
  });
  assert.equal(receipt.status, 201);
  assert.equal(receipt.data.booking_ref, null);
  assert.ok(!receipt.data.payload.includes(ALPHA_BOOKING_REF));

  const ok = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.data.id });
  assert.equal(ok.data.verdict, 'VERIFIED');
});

test('npm run alpha:cycle prints VERIFIED for all four actions and exits 0', { timeout: 30000 }, async () => {
  const out = await new Promise((resolve, reject) => {
    execFile(process.execPath, [path.join(__dirname, '..', 'scripts', 'alpha-cycle.js')],
      { timeout: 20000 }, (err, stdout, stderr) => {
        if (err) return reject(new Error(`alpha-cycle exited ${err.code}: ${stdout}\n${stderr}`));
        resolve(stdout);
      });
  });
  assert.match(out, /Health ok, 14 passports/);
  assert.match(out, /Default listing still shows only the 4 demo personas/);
  assert.match(out, /book receipt created/);
  assert.match(out, /pay receipt created/);
  assert.match(out, /modify receipt created/);
  assert.match(out, /cancel receipt created/);
  assert.match(out, /Verify book receipt → VERIFIED/);
  assert.match(out, /Verify pay receipt → VERIFIED/);
  assert.match(out, /Verify modify receipt → VERIFIED/);
  assert.match(out, /Verify cancel receipt → VERIFIED/);
  assert.match(out, /Verify tampered cancel receipt \(\$999\) → FAILED \/ receipt_integrity/);
  assert.match(out, /ALPHA CYCLE PASS/);
});
