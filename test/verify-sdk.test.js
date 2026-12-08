'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Offline-first verification SDK: the real server issues receipts and the
// signed revocation list; the SDK verifies them with no server involved,
// except when a RevocationCache re-fetches GET /api/revocations.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-sdk-')), 'test.db');
process.env.PORT = '0';
process.env.PER_PASSPORT_RATE_LIMIT_MAX = '100';
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app } = require('../src/server');
const cryptoLib = require('../src/crypto');
const sdk = require('../src/verify-sdk');
const { verifyReceipt, verifyReceiptWithRevocations, createRevocationCache } = sdk;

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

async function issue(passportId, amount, merchant = 'SDK test merchant') {
  const r = await post('/api/receipts', {
    passport_id: passportId, action: 'book', instruction: 'SDK test purchase', merchant, amount,
  });
  assert.equal(r.status, 201, JSON.stringify(r.data));
  const passport = (await get(`/api/passports/${passportId}`)).data;
  return { receipt: r.data, passport };
}

const MIN = 60 * 1000;
const offlineFetch = async () => { throw new Error('network unreachable'); };

test('a real receipt verifies offline (passport, and bare public key)', async () => {
  const { receipt, passport } = await issue('maya-002', 189.99);
  const full = verifyReceipt(receipt, passport);
  assert.equal(full.verdict, 'VERIFIED', full.detail);
  assert.equal(full.verified_with_key, 'current');
  assert.equal(full.checks.receipt_integrity, true);
  assert.equal(full.checks.expiry, true);

  // Bare key in each accepted encoding; expiry is skipped, not passed.
  const der = require('node:crypto').createPublicKey(passport.public_key).export({ type: 'spki', format: 'der' });
  for (const key of [passport.public_key, Buffer.from(passport.public_key).toString('base64'), der.toString('hex')]) {
    const bare = verifyReceipt(receipt, key);
    assert.equal(bare.verdict, 'VERIFIED', bare.detail);
    assert.equal(bare.checks.expiry, null);
  }

  // The wrong key fails, and a private key is refused outright.
  const other = cryptoLib.generateKeypair();
  assert.equal(verifyReceipt(receipt, other.publicKeyPem).reason, 'bad_signature');
  assert.throws(() => verifyReceipt(receipt, other.privateKeyPem), sdk.VerifyInputError);
});

test('a tampered receipt fails receipt_integrity', async () => {
  const { receipt, passport } = await issue('maya-002', 189.99);
  const tampered = { ...receipt, amount: 19.99 };
  assert.equal(verifyReceipt(tampered, passport).reason, 'receipt_integrity');
  // Bare-key mode: the payload still hashes fine, but no longer matches
  // the visible amount — which is exactly what value-tiering reads.
  assert.equal(verifyReceipt(tampered, passport.public_key).reason, 'receipt_integrity');
  // Payload edited too → hash no longer matches.
  const payloadEdit = { ...tampered, payload: receipt.payload.replace('|189.99|', '|19.99|') };
  assert.equal(verifyReceipt(payloadEdit, passport.public_key).reason, 'receipt_integrity');
  // With a revocation list too, integrity still wins.
  const list = (await get('/api/revocations')).data;
  const r = await verifyReceiptWithRevocations(tampered, passport, list);
  assert.equal(r.verdict, 'FAILED');
  assert.equal(r.reason, 'receipt_integrity');
});

test('a passport revoked after export fails once the fresh list is fetched', async () => {
  const { receipt } = await issue('dario-005', 40);
  const bundle = (await get('/api/passports/dario-005/export')).data;
  assert.equal(bundle.passport.revoked_at, null);

  // Before revocation: the bundle's own snapshot list verifies it.
  const before = await verifyReceiptWithRevocations(receipt, bundle.passport, bundle.revocations);
  assert.equal(before.verdict, 'VERIFIED', before.detail);
  assert.equal(before.stale_revocation_list, false);

  const revoked = await post('/api/passports/dario-005/revoke', {});
  assert.ok(revoked.data.revoked_at);

  // The exported passport JSON is now stale (revoked_at null), but the
  // cache fetches the signed list and catches it.
  const cache = createRevocationCache({ url: base });
  assert.deepEqual(await cache.refresh(), { ok: true });
  const after = await verifyReceiptWithRevocations(receipt, bundle.passport, cache);
  assert.equal(after.verdict, 'FAILED');
  assert.equal(after.reason, 'revoked');
  assert.equal(after.checks.revocation, false);
  assert.match(after.detail, /revoked at/);
});

test('stale list: high value fails closed, low value proceeds with a warning', async () => {
  const high = await issue('jay-003', 150); // 15000 cents ≥ 10000
  const low = await issue('jay-003', 25); // 2500 cents
  const list = (await get('/api/revocations')).data;
  const now = Date.parse(list.issued_at) + 16 * MIN;

  // Fresh list: both verify, no warning.
  const fresh = await verifyReceiptWithRevocations(high.receipt, high.passport, list);
  assert.equal(fresh.verdict, 'VERIFIED', fresh.detail);
  assert.equal(fresh.stale_revocation_list, false);
  assert.equal(fresh.value_tier, 'high');

  // 16 min old, static list (nothing to re-fetch from): high value fails closed.
  const h = await verifyReceiptWithRevocations(high.receipt, high.passport, list, { now });
  assert.equal(h.verdict, 'FAILED');
  assert.equal(h.reason, 'revocation_list_stale');
  assert.equal(h.stale_revocation_list, true);

  // Low value proceeds, flagged.
  const l = await verifyReceiptWithRevocations(low.receipt, low.passport, list, { now });
  assert.equal(l.verdict, 'VERIFIED', l.detail);
  assert.equal(l.stale_revocation_list, true);
  assert.equal(l.value_tier, 'low');
  assert.match(l.warning, /stale/);

  // Tier comes from the signed amount only; exactly $100 is high value;
  // float noise is rounded away.
  assert.equal(sdk.receiptAmountCents({ amount: 100 }), 10000);
  assert.equal(sdk.receiptAmountCents({ amount: 189.99 }), 18999);
  assert.equal(sdk.receiptAmountCents({ amount: 25, amount_cents: 1 }), 2500);
  const edge = await issue('jay-003', 100);
  assert.equal((await verifyReceiptWithRevocations(edge.receipt, edge.passport, list, { now })).reason, 'revocation_list_stale');

  // Cache whose re-fetch fails (offline): still fails closed for high value.
  let clock = now;
  const offline = createRevocationCache({ url: base, fetch: offlineFetch, now: () => clock });
  assert.equal(offline.ingest(list).valid, true);
  const off = await verifyReceiptWithRevocations(high.receipt, high.passport, offline);
  assert.equal(off.reason, 'revocation_list_stale');
  assert.match(off.detail, /Re-fetch failed/);

  // Cache that can reach the server: re-fetches and verifies.
  // (Real clock, 200ms bound: the held list goes stale, the re-fetch is fresh.)
  const online = createRevocationCache({ url: base, maxAgeMs: 200 });
  assert.equal(online.ingest(list).valid, true);
  await new Promise((r) => setTimeout(r, 250));
  assert.equal(online.isStale(), true);
  const on = await verifyReceiptWithRevocations(high.receipt, high.passport, online);
  assert.equal(on.verdict, 'VERIFIED', on.detail);
  assert.equal(on.stale_revocation_list, false);
  assert.notEqual(online.list.issued_at, list.issued_at);

  // No list at all: high value fails closed, low value warns.
  assert.equal((await verifyReceiptWithRevocations(high.receipt, high.passport, null)).reason, 'revocation_list_stale');
  const none = await verifyReceiptWithRevocations(low.receipt, low.passport, null);
  assert.equal(none.verdict, 'VERIFIED');
  assert.equal(none.stale_revocation_list, true);

  // Custom bound: 30 min tolerates a 16-min-old list.
  const custom = await verifyReceiptWithRevocations(high.receipt, high.passport, list, { now, maxAgeMs: 30 * MIN });
  assert.equal(custom.verdict, 'VERIFIED', custom.detail);
});

test('a tampered revocation list fails revocation_list_integrity', async () => {
  const { receipt, passport } = await issue('maya-002', 25);
  const list = (await get('/api/revocations')).data;
  assert.ok(list.entries.length >= 1);

  // Revocation silently dropped.
  const dropped = { ...list, entries: [] };
  let r = await verifyReceiptWithRevocations(receipt, passport, dropped);
  assert.equal(r.verdict, 'FAILED');
  assert.equal(r.reason, 'revocation_list_integrity');

  // Backdated to look fresh.
  r = await verifyReceiptWithRevocations(receipt, passport, { ...list, issued_at: new Date().toISOString() + 'x' });
  assert.equal(r.reason, 'revocation_list_integrity');

  // Re-signed by an attacker with their own key: the signature checks out
  // against the embedded key, so only issuer pinning catches it.
  const attacker = cryptoLib.generateKeypair();
  const { canonicalRevocationPayload } = require('../src/revocations');
  const forged = {
    ...list, entries: [], count: 0, public_key: attacker.publicKeyPem,
    signature: cryptoLib.signPayload(attacker.privateKeyPem, canonicalRevocationPayload(list.issued_at, [])),
  };
  r = await verifyReceiptWithRevocations(receipt, passport, forged, { issuerPublicKey: list.public_key });
  assert.equal(r.reason, 'revocation_list_integrity');
  assert.match(r.detail, /pinned issuer key/);

  // A cache never accepts a tampered list, and keeps the last good one.
  const cache = createRevocationCache({ url: base, issuerPublicKey: list.public_key });
  assert.equal(cache.ingest(dropped).reason, 'revocation_list_integrity');
  assert.equal(cache.ingest(forged).reason, 'revocation_list_integrity');
  assert.equal(cache.list, null);
  assert.equal(cache.ingest(list).valid, true);
  const tamperFetch = async () => ({ ok: true, json: async () => dropped });
  const evil = createRevocationCache({ url: base, fetch: tamperFetch });
  const res = await evil.refresh();
  assert.equal(res.ok, false);
  assert.equal(res.reason, 'revocation_list_integrity');
});

test('revocation cache persists to disk, re-verifies on load, and refuses rollback', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-sdk-cache-'));
  const cacheFile = path.join(dir, 'revocations.json');
  const a = createRevocationCache({ url: base, cacheFile });
  assert.deepEqual(await a.refresh(), { ok: true });
  assert.ok(fs.existsSync(cacheFile));

  // A new process (offline) picks the list up from disk.
  const b = createRevocationCache({ url: base, cacheFile, fetch: offlineFetch });
  assert.equal(b.list.signature, a.list.signature);
  assert.equal(b.isStale(), false);

  // Tampered on disk → ignored.
  const stored = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
  stored.list.entries = [];
  fs.writeFileSync(cacheFile, JSON.stringify(stored));
  const c = createRevocationCache({ url: base, cacheFile, fetch: offlineFetch });
  assert.equal(c.list, null);

  // Rollback: an older (validly signed) list does not replace a newer one.
  const older = a.list;
  await new Promise((r) => setTimeout(r, 5));
  const newer = (await get('/api/revocations')).data;
  const d = createRevocationCache({ url: base });
  d.ingest(newer);
  assert.equal(d.ingest(older).kept_newer, true);
  assert.equal(d.list.issued_at, newer.issued_at);
});

test('CLI uses the SDK: stale bundle list fails closed for high value', async () => {
  const { execFileSync } = require('node:child_process');
  const { receipt, passport } = await issue('maya-002', 150);
  const list = (await get('/api/revocations')).data;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-sdk-cli-'));
  const files = { receipt: path.join(dir, 'r.json'), passport: path.join(dir, 'p.json'), list: path.join(dir, 'l.json') };
  fs.writeFileSync(files.receipt, JSON.stringify(receipt));
  fs.writeFileSync(files.passport, JSON.stringify(passport));
  fs.writeFileSync(files.list, JSON.stringify(list));
  const run = (extra) => {
    try {
      return { code: 0, out: execFileSync(process.execPath, [path.join(__dirname, '..', 'scripts', 'verify-receipt.js'),
        '--receipt', files.receipt, '--passport', files.passport, '--revocations', files.list, '--json', ...extra], { encoding: 'utf8' }) };
    } catch (e) {
      return { code: e.status, out: e.stdout || '' };
    }
  };
  const ok = run([]);
  assert.equal(ok.code, 0, ok.out);
  // --max-age-minutes 0 makes any list stale → high value fails closed.
  const stale = run(['--max-age-minutes', '0']);
  assert.equal(stale.code, 1, stale.out);
  assert.equal(JSON.parse(stale.out).results[0].reason, 'revocation_list_stale');
  // Raise the high-value bar above $150 → low value, proceeds with warning.
  const warn = run(['--max-age-minutes', '0', '--high-value-cents', '20000']);
  assert.equal(warn.code, 0, warn.out);
  assert.equal(JSON.parse(warn.out).results[0].stale_revocation_list, true);
});
