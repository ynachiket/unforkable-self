'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Threshold signing stub (PRODUCTION.md step 3): 2-of-3 Shamir split of
// the demo issuer key. The property that matters: no single share can sign.
const cryptoLib = require('../src/crypto');
const { openDb } = require('../src/db');
const { buildRevocationList } = require('../src/revocations');
const sdk = require('../src/verify-sdk');
const {
  ThresholdKeyStore, ThresholdError, splitShares, combineShares, interpolateSecret,
  privateKeyFromSeed, seedFromPrivateKey, gfMul, gfDiv,
} = require('../src/threshold');

const issuer = crypto.generateKeyPairSync('ed25519');
const issuerPub = issuer.publicKey.export({ type: 'spki', format: 'pem' });
const split = splitShares(issuer.privateKey);
const [s1, s2, s3] = split.shares;
const MSG = 'revocations/2|["2026-12-08T00:00:00.000Z",0,[]]';
const insufficient = (err) => err instanceof ThresholdError && err.code === 'insufficient_shares';

test('GF(256) arithmetic: multiply / divide are inverse', () => {
  for (let a = 1; a < 256; a += 7) {
    for (let b = 1; b < 256; b += 11) assert.equal(gfDiv(gfMul(a, b), b), a);
  }
  assert.equal(gfMul(0x57, 0x83), 0xc1); // FIPS-197 worked example
});

test('split produces 3 shares of a 2-of-3 scheme bound to the issuer public key', () => {
  assert.equal(split.shares.length, 3);
  assert.equal(split.public_key, issuerPub);
  for (const s of split.shares) {
    assert.equal(s.threshold, 2);
    assert.equal(s.total, 3);
    assert.equal(s.public_key_fingerprint, cryptoLib.fingerprint(issuerPub));
    assert.notEqual(s.share, seedFromPrivateKey(issuer.privateKey).toString('hex'), 'a share must not be the seed');
  }
});

test('any 2 of 3 shares sign, and the signature verifies against the unchanged issuer key', () => {
  const direct = crypto.sign(null, Buffer.from(MSG), issuer.privateKey).toString('base64');
  for (const pair of [[s1, s2], [s1, s3], [s2, s3], [s3, s1], [s1, s2, s3]]) {
    const ks = new ThresholdKeyStore({ publicKey: issuerPub, shares: pair });
    const sig = ks.sign(MSG);
    assert.ok(cryptoLib.verifySignature(issuerPub, MSG, sig));
    assert.equal(sig, direct); // Ed25519 is deterministic: same key, same signature
  }
});

test('no single share can sign', () => {
  for (const one of [s1, s2, s3]) {
    const ks = new ThresholdKeyStore({ publicKey: issuerPub, shares: [one] });
    assert.throws(() => ks.sign(MSG), insufficient);
    // The same share twice is still one share.
    assert.throws(() => new ThresholdKeyStore({ publicKey: issuerPub, shares: [one, { ...one }] }).sign(MSG), insufficient);
    assert.throws(() => combineShares([one]), insufficient);

    // Bypass the refusal: use the share's raw bytes as a key. The result
    // is some unrelated Ed25519 key — its signatures do not verify.
    const rogue = privateKeyFromSeed(Buffer.from(one.share, 'hex'));
    const sig = crypto.sign(null, Buffer.from(MSG), rogue).toString('base64');
    assert.equal(cryptoLib.verifySignature(issuerPub, MSG, sig), false);
  }
  assert.throws(() => new ThresholdKeyStore({ publicKey: issuerPub, shares: [] }).sign(MSG), insufficient);
});

test('a single share reveals nothing: every possible secret byte is consistent with it', () => {
  // For share (x, y) and ANY candidate secret v, the line through (0, v)
  // and (x, y) gives a valid second share at x' — so one share alone
  // cannot distinguish the real key from any of the 256 values per byte.
  const x = s1.index;
  const y0 = Buffer.from(s1.share, 'hex')[0];
  const reachable = new Set();
  for (let v = 0; v < 256; v += 1) {
    const slope = gfDiv(y0 ^ v, x); // y = v + slope*x
    const x2 = 2;
    const forged = v ^ gfMul(slope, x2);
    const got = interpolateSecret([{ x, y: Buffer.from([y0]) }, { x: x2, y: Buffer.from([forged]) }])[0];
    assert.equal(got, v);
    reachable.add(got);
  }
  assert.equal(reachable.size, 256);
});

test('tampered or mixed shares are rejected, not turned into a wrong key', () => {
  const tampered = { ...s2, share: (Buffer.from(s2.share, 'hex').map((b, i) => (i === 0 ? b ^ 1 : b))).toString('hex') };
  assert.throws(() => combineShares([s1, tampered]), (e) => e.code === 'share_mismatch');
  const other = splitShares(crypto.generateKeyPairSync('ed25519').privateKey);
  assert.throws(() => combineShares([s1, other.shares[1]]), (e) => e.code === 'invalid_shares');
  assert.throws(() => combineShares([s1, { ...s2, share: 'zz' }]), (e) => e.code === 'invalid_shares');
  // Two valid shares of a different key do not sign for this keystore.
  assert.throws(() => new ThresholdKeyStore({ publicKey: issuerPub, shares: other.shares.slice(0, 2) }).sign(MSG),
    (e) => e.code === 'share_mismatch');
});

test('ThresholdKeyStore implements the KeyStore interface: signs a revocation list a pinned verifier accepts', () => {
  const db = openDb(path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-threshold-')), 't.db'));
  const ks = new ThresholdKeyStore({ publicKey: issuerPub, shares: [s2, s3] });
  const list = buildRevocationList(db, cryptoLib, { keyStore: ks });
  assert.equal(list.public_key, issuerPub);
  assert.equal(sdk.checkRevocationList(list, { issuerPublicKey: issuerPub }).valid, true);
  const d = JSON.stringify(ks);
  assert.match(d, /"kind":"threshold"/);
  for (const s of split.shares) assert.ok(!d.includes(s.share), 'describe() must not include share material');
  // Demo issuer key never stored by this path either.
  assert.equal(db.prepare("SELECT name FROM sqlite_master WHERE name = 'issuer_key'").get(), undefined);
});
