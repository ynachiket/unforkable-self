'use strict';
// Threshold signing for the issuer key (PRODUCTION.md step 3) — STUB.
//
// ── Production design (not built here) ────────────────────────────────────
// Goal: no single person or machine can sign a revocation list alone.
//
//   * 2-of-3 signers. Three signer nodes, each in a different failure and
//     trust domain (e.g. two cloud HSM partitions in different regions /
//     accounts + one offline HSM held by a separate team). Any two can
//     sign; one compromised or lost node can neither sign nor block.
//   * FROST threshold Schnorr for Ed25519 (RFC 9591, FROST(Ed25519,
//     SHA-512)). Distributed key generation, so the full private key
//     NEVER exists anywhere — not at generation, not at signing. Each
//     signer holds one share in its HSM; a signing round is commit →
//     partial-sign → aggregate. The aggregate is an ordinary Ed25519
//     signature, so every existing verifier (verify-sdk.js, the offline
//     CLI, merchants) keeps working unchanged against the group public key.
//   * The coordinator (this server) only aggregates partial signatures. It
//     holds no share and cannot sign; compromising it yields nothing.
//   * Each signer independently checks what it signs (a revocation-list
//     payload whose sequence is ≥ the last one it signed) and logs it to an
//     append-only audit log — a stolen coordinator cannot get a rolled-back
//     list signed.
//   * Share refresh (proactive resharing) on a schedule and after any
//     signer is replaced, without changing the group public key; full key
//     rotation via scripts/rotate-issuer-key.js when the group key changes.
//
// ── What this module actually does (demo) ─────────────────────────────────
// A local 2-of-3 Shamir secret split of the demo issuer key's 32-byte
// Ed25519 seed over GF(2^8), plus a ThresholdKeyStore that implements the
// KeyStore interface (src/keystore.js) by recombining ≥2 shares in memory
// for each signature and wiping the seed afterwards.
//
// HONEST LIMITS: Shamir is secret *sharing*, not threshold *signing* — the
// combiner briefly holds the whole key, and the dealer (splitShares) held
// it before splitting. That is exactly the gap FROST closes. What the demo
// does prove, and test/threshold.test.js checks:
//   * one share alone cannot sign (the signer refuses, and the share's
//     bytes used as a key produce signatures that do not verify);
//   * one share alone carries zero information about the key — for every
//     possible secret there is a second share consistent with it;
//   * any 2 of the 3 shares produce signatures that verify against the
//     unchanged issuer public key.

const crypto = require('node:crypto');

const THRESHOLD = 2;
const TOTAL = 3;
const SHARE_FORMAT = 'unforkable-self-issuer-share/1';
// PKCS#8 DER prefix for an Ed25519 private key; followed by the 32-byte seed.
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

class ThresholdError extends Error {
  constructor(message, code = 'threshold_error') {
    super(message);
    this.name = 'ThresholdError';
    this.code = code;
  }
}

// --- GF(2^8) arithmetic (AES polynomial x^8 + x^4 + x^3 + x + 1) ------------
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    EXP[i] = x;
    LOG[x] = i;
    // multiply by generator 3: x*2 xor x
    let x2 = x << 1;
    if (x2 & 0x100) x2 ^= 0x11b;
    x = x2 ^ x;
  }
  for (let i = 255; i < 512; i += 1) EXP[i] = EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}
function gfDiv(a, b) {
  if (b === 0) throw new ThresholdError('division by zero in GF(256)');
  if (a === 0) return 0;
  return EXP[(LOG[a] + 255 - LOG[b]) % 255];
}

// --- Seed <-> key ---------------------------------------------------------------

function seedFromPrivateKey(privateKey) {
  const key = typeof privateKey === 'string' || Buffer.isBuffer(privateKey)
    ? crypto.createPrivateKey(privateKey) : privateKey;
  if (key.asymmetricKeyType !== 'ed25519') throw new ThresholdError('Only Ed25519 issuer keys can be split.');
  const der = key.export({ type: 'pkcs8', format: 'der' });
  return Buffer.from(der.subarray(der.length - 32));
}

function privateKeyFromSeed(seed) {
  return crypto.createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' });
}

function publicKeyPemOf(privateKey) {
  return crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'pem' });
}

function fingerprintOf(publicKeyPem) {
  return crypto.createHash('sha256').update(publicKeyPem, 'utf8').digest('hex');
}

// --- Split / combine ----------------------------------------------------------

// Split an Ed25519 private key (PEM or KeyObject) into 3 shares, any 2 of
// which reconstruct it. Each byte of the seed is the constant term of an
// independent random degree-1 polynomial over GF(256); share i is the
// polynomial evaluated at x = i. Every share carries the group public key
// fingerprint so mixed-up shares from different keys are rejected.
function splitShares(privateKey, { threshold = THRESHOLD, total = TOTAL } = {}) {
  if (threshold !== THRESHOLD || total !== TOTAL) {
    throw new ThresholdError(`This demo supports ${THRESHOLD}-of-${TOTAL} only.`);
  }
  const seed = seedFromPrivateKey(privateKey);
  const publicKeyPem = publicKeyPemOf(privateKeyFromSeed(seed));
  const fp = fingerprintOf(publicKeyPem);
  const coeffs = crypto.randomBytes(seed.length); // degree-1 coefficient per byte
  const shares = [];
  for (let x = 1; x <= total; x += 1) {
    const y = Buffer.alloc(seed.length);
    for (let i = 0; i < seed.length; i += 1) y[i] = seed[i] ^ gfMul(coeffs[i], x);
    shares.push({ format: SHARE_FORMAT, index: x, threshold, total, public_key_fingerprint: fp, share: y.toString('hex') });
  }
  seed.fill(0);
  coeffs.fill(0);
  return { public_key: publicKeyPem, public_key_fingerprint: fp, shares };
}

function validateShares(shares) {
  if (!Array.isArray(shares)) throw new ThresholdError('Shares must be an array.', 'invalid_shares');
  const valid = shares.filter((s) => s && s.format === SHARE_FORMAT && Number.isInteger(s.index)
    && s.index >= 1 && s.index <= 255 && typeof s.share === 'string' && /^[0-9a-f]{64}$/.test(s.share));
  if (valid.length !== shares.length) throw new ThresholdError('Malformed share.', 'invalid_shares');
  const byIndex = new Map();
  for (const s of valid) byIndex.set(s.index, s);
  const distinct = [...byIndex.values()];
  const fps = new Set(distinct.map((s) => s.public_key_fingerprint));
  if (fps.size > 1) throw new ThresholdError('Shares belong to different issuer keys.', 'invalid_shares');
  const threshold = distinct.length ? distinct[0].threshold : THRESHOLD;
  if (distinct.length < threshold) {
    throw new ThresholdError(
      `Need ${threshold} distinct shares to sign, got ${distinct.length}. No single share can sign.`,
      'insufficient_shares',
    );
  }
  return distinct.slice(0, threshold);
}

// Lagrange interpolation at x = 0 over GF(256), byte by byte. Pure maths —
// no validation, no key checks. Exposed for the zero-knowledge test.
function interpolateSecret(points) {
  const len = points[0].y.length;
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) {
    let acc = 0;
    for (let j = 0; j < points.length; j += 1) {
      let basis = 1;
      for (let m = 0; m < points.length; m += 1) {
        if (m === j) continue;
        // l_j(0) = Π x_m / (x_m - x_j); subtraction is xor in GF(2^8)
        basis = gfMul(basis, gfDiv(points[m].x, points[m].x ^ points[j].x));
      }
      acc ^= gfMul(points[j].y[i], basis);
    }
    out[i] = acc;
  }
  return out;
}

// Reconstruct the private KeyObject from ≥ threshold shares. Checks the
// result against the fingerprint the shares carry: a corrupted or forged
// share fails here instead of producing a wrong key.
function combineShares(shares) {
  const use = validateShares(shares);
  const seed = interpolateSecret(use.map((s) => ({ x: s.index, y: Buffer.from(s.share, 'hex') })));
  try {
    const key = privateKeyFromSeed(seed);
    if (fingerprintOf(publicKeyPemOf(key)) !== use[0].public_key_fingerprint) {
      throw new ThresholdError('Shares do not reconstruct the issuer key (corrupted or forged share).', 'share_mismatch');
    }
    return key;
  } finally {
    seed.fill(0);
  }
}

// --- ThresholdKeyStore (KeyStore interface) ------------------------------------

// Holds shares — in production each would sit in a separate signer; here
// they sit in one process, which is the point the stub documents. sign()
// refuses with fewer than `threshold` distinct shares.
class ThresholdKeyStore {
  constructor({ publicKey, shares }) {
    if (typeof publicKey !== 'string') throw new ThresholdError('ThresholdKeyStore needs the group public key.');
    this.kind = 'threshold';
    this.demo = true;
    this.#publicKeyPem = publicKey;
    this.#shares = Array.isArray(shares) ? shares.slice() : [];
  }

  #publicKeyPem;
  #shares;

  publicKey() { return this.#publicKeyPem; }
  fingerprint() { return fingerprintOf(this.#publicKeyPem); }
  shareCount() { return new Set(this.#shares.map((s) => s && s.index)).size; }

  sign(payload) {
    const key = combineShares(this.#shares); // throws insufficient_shares with < 2
    if (publicKeyPemOf(key) !== this.#publicKeyPem) {
      throw new ThresholdError('Shares do not match this keystore\'s public key.', 'share_mismatch');
    }
    return crypto.sign(null, Buffer.from(payload, 'utf8'), key).toString('base64');
  }

  describe() {
    return {
      kind: this.kind,
      demo: true,
      scheme: `shamir-${THRESHOLD}-of-${TOTAL} (demo; production: FROST RFC 9591)`,
      shares_present: this.shareCount(),
      threshold: THRESHOLD,
      public_key_fingerprint: this.fingerprint(),
    };
  }

  toJSON() { return this.describe(); }
}

module.exports = {
  THRESHOLD,
  TOTAL,
  SHARE_FORMAT,
  ThresholdError,
  ThresholdKeyStore,
  splitShares,
  combineShares,
  interpolateSecret,
  privateKeyFromSeed,
  seedFromPrivateKey,
  gfMul,
  gfDiv,
};
