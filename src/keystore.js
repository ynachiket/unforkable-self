'use strict';
// Key custody (PRODUCTION.md step 3) — the issuer key behind an interface.
//
// The issuer key signs the revocation list. Whoever holds it can tell
// every offline verifier "nothing is revoked", so it is the most
// sensitive key in the system. This module puts it behind a KeyStore
// interface so the rest of the code never touches private key material:
//
//   KeyStore interface (duck-typed):
//     kind                    'file' | 'env' | 'threshold' (…'kms' / 'hsm' later)
//     demo                    true only for demo custody
//     publicKey()             issuer public key, SPKI PEM
//     fingerprint()           sha256 hex of publicKey()
//     sign(payload)           base64 Ed25519 signature over a utf8 string
//     describe()              safe, JSON-able summary — never key material
//     toJSON()                same as describe(), so an accidental
//                             res.json(keyStore) / JSON.stringify leaks nothing
//
// There is deliberately no getPrivateKey(). A production KMS/HSM backend
// (AWS KMS, GCP KMS, Cloud HSM, a FROST signer quorum — see threshold.js)
// implements the same four methods with sign() as a remote call; nothing
// else in the codebase changes.
//
// Implementations here:
//   FileKeyStore  DEMO ONLY. The legacy custody: issuer keypair generated
//                 on first use and stored in SQLite (issuer_key table),
//                 private key next to the data it protects. Anyone with a
//                 copy of the DB file can forge revocation lists.
//   EnvKeyStore   Issuer private key loaded at startup from
//                 ISSUER_PRIVATE_KEY (PEM in the env, e.g. a platform
//                 secret) or ISSUER_KEY_PATH (PEM file, e.g. a mounted
//                 secret). Held only as a non-extractable-by-API KeyObject
//                 in a private field: never written to the DB, never
//                 logged, never returned by any API.
//
// Selection policy — createKeyStoreFromEnv():
//   1. ISSUER_PRIVATE_KEY or ISSUER_KEY_PATH set → EnvKeyStore. If the
//      value is unreadable / not an Ed25519 private key, startup FAILS
//      (KeyCustodyError) — never a silent fall back to demo custody.
//   2. Neither set + DEMO_KEY_CUSTODY=1 → FileKeyStore with a loud
//      warning — but REFUSED when NODE_ENV=production.
//   3. Neither set, no flag → startup FAILS with instructions.

const crypto = require('node:crypto');
const fs = require('node:fs');

class KeyCustodyError extends Error {
  constructor(message, code = 'key_custody_error') {
    super(message);
    this.name = 'KeyCustodyError';
    this.code = code;
  }
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function signWith(keyObject, payload) {
  return crypto.sign(null, Buffer.from(payload, 'utf8'), keyObject).toString('base64');
}

// Parse an Ed25519 private key; returns a KeyObject or throws KeyCustodyError.
// Accepts a PEM, a PEM with literal "\n" escapes (common for env vars set
// through dashboards), or a base64-encoded PEM.
function parseIssuerPrivateKey(raw, source) {
  if (typeof raw !== 'string' && !Buffer.isBuffer(raw)) {
    throw new KeyCustodyError(`Issuer key from ${source} is empty.`, 'issuer_key_invalid');
  }
  let text = String(raw).trim();
  if (!text) throw new KeyCustodyError(`Issuer key from ${source} is empty.`, 'issuer_key_invalid');
  if (!text.includes('-----BEGIN') && /^[A-Za-z0-9+/=\s]+$/.test(text)) {
    const decoded = Buffer.from(text, 'base64').toString('utf8');
    if (decoded.includes('-----BEGIN')) text = decoded.trim();
  }
  if (text.includes('\\n')) text = text.replace(/\\n/g, '\n');
  let key;
  try {
    key = crypto.createPrivateKey(text);
  } catch {
    // Do not echo the value — it may be (part of) a real secret.
    throw new KeyCustodyError(`Issuer key from ${source} is not a readable PEM private key.`, 'issuer_key_invalid');
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new KeyCustodyError(
      `Issuer key from ${source} is ${key.asymmetricKeyType}, expected ed25519.`, 'issuer_key_invalid',
    );
  }
  return key;
}

// --- FileKeyStore (DEMO ONLY) ----------------------------------------------

class FileKeyStore {
  constructor(db, cryptoLib) {
    if (!db) throw new KeyCustodyError('FileKeyStore needs a database.');
    this.kind = 'file';
    this.demo = true;
    this.#db = db;
    this.#cryptoLib = cryptoLib || require('./crypto');
  }

  #db;
  #cryptoLib;

  #row() {
    // Lazy require: revocations.js requires this module too.
    return require('./revocations').getOrCreateIssuerKey(this.#db, this.#cryptoLib);
  }

  publicKey() { return this.#row().public_key; }
  fingerprint() { return sha256Hex(this.publicKey()); }
  sign(payload) { return this.#cryptoLib.signPayload(this.#row().private_key, payload); }

  describe() {
    return {
      kind: this.kind,
      demo: true,
      warning: 'DEMO KEY CUSTODY: issuer private key stored in SQLite. Not for production.',
      public_key_fingerprint: this.fingerprint(),
    };
  }

  toJSON() { return this.describe(); }
}

// --- EnvKeyStore --------------------------------------------------------------

class EnvKeyStore {
  // opts.privateKeyPem — PEM string (from env), or
  // opts.keyPath       — path to a PEM file.
  // opts.source        — label for errors / describe() (never the value).
  constructor({ privateKeyPem, keyPath, source } = {}) {
    let raw;
    let label = source;
    if (keyPath) {
      label = label || `ISSUER_KEY_PATH (${keyPath})`;
      try {
        raw = fs.readFileSync(keyPath, 'utf8');
      } catch (err) {
        throw new KeyCustodyError(`Cannot read issuer key from ${label}: ${err.code || err.message}.`, 'issuer_key_unreadable');
      }
    } else {
      label = label || 'ISSUER_PRIVATE_KEY';
      raw = privateKeyPem;
    }
    this.#key = parseIssuerPrivateKey(raw, label);
    this.#publicKeyPem = crypto.createPublicKey(this.#key).export({ type: 'spki', format: 'pem' });
    this.kind = 'env';
    this.demo = false;
    this.source = keyPath ? 'file' : 'env';
  }

  #key;
  #publicKeyPem;

  publicKey() { return this.#publicKeyPem; }
  fingerprint() { return sha256Hex(this.#publicKeyPem); }
  sign(payload) { return signWith(this.#key, payload); }

  describe() {
    return {
      kind: this.kind,
      demo: false,
      source: this.source,
      public_key_fingerprint: this.fingerprint(),
    };
  }

  toJSON() { return this.describe(); }
}

// --- Selection policy ---------------------------------------------------------

function isProductionMode(env = process.env) {
  return env.NODE_ENV === 'production';
}

// opts: { env, db, cryptoLib, logger } — env defaults to process.env,
// logger to console. Throws KeyCustodyError on any misconfiguration.
function createKeyStoreFromEnv({ env = process.env, db, cryptoLib, logger = console } = {}) {
  const inline = env.ISSUER_PRIVATE_KEY;
  const keyPath = env.ISSUER_KEY_PATH;
  if (inline && keyPath) {
    throw new KeyCustodyError(
      'Both ISSUER_PRIVATE_KEY and ISSUER_KEY_PATH are set — set exactly one, so there is no doubt which key signs.',
      'issuer_key_ambiguous',
    );
  }
  if (keyPath) return new EnvKeyStore({ keyPath });
  if (inline !== undefined && inline !== '') return new EnvKeyStore({ privateKeyPem: inline });

  if (env.DEMO_KEY_CUSTODY === '1') {
    if (isProductionMode(env)) {
      throw new KeyCustodyError(
        'DEMO_KEY_CUSTODY=1 is refused when NODE_ENV=production. Configure ISSUER_KEY_PATH or ISSUER_PRIVATE_KEY.',
        'demo_custody_refused',
      );
    }
    logger.warn('WARNING: DEMO_KEY_CUSTODY=1 — issuer private key is stored in SQLite (demo custody). '
      + 'Never use this in production; set ISSUER_KEY_PATH or ISSUER_PRIVATE_KEY.');
    return new FileKeyStore(db, cryptoLib);
  }
  throw new KeyCustodyError(
    'No issuer key configured. Set ISSUER_KEY_PATH (PEM file) or ISSUER_PRIVATE_KEY (PEM), '
    + 'or DEMO_KEY_CUSTODY=1 for local demo custody (refused when NODE_ENV=production). '
    + 'Generate a key with: node scripts/rotate-issuer-key.js --out <path>',
    'issuer_key_missing',
  );
}

module.exports = {
  KeyCustodyError,
  FileKeyStore,
  EnvKeyStore,
  createKeyStoreFromEnv,
  isProductionMode,
  parseIssuerPrivateKey,
};
