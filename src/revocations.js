'use strict';
// Signed revocation list — GET /api/revocations.
//
// An offline verifier that holds an export bundle can check receipts
// without calling our server, but until now it could not know a passport
// was revoked *after* the bundle was exported. This closes that gap.
//
// The list is signed by the issuer key through a KeyStore (src/keystore.js,
// PRODUCTION.md step 3): EnvKeyStore loads it from ISSUER_KEY_PATH /
// ISSUER_PRIVATE_KEY and never stores it in the DB; FileKeyStore is the
// legacy demo custody (keypair generated on first use, stored in SQLite),
// only allowed with DEMO_KEY_CUSTODY=1 outside production.
// The list is signed over a canonical payload, so a verifier can check
// the signature with the embedded public key and know the list itself
// was not tampered with. The list is a snapshot: it is only as fresh as
// its issued_at — a verifier should fetch a fresh list for high-value
// checks, and treat a stale list as a warning, not proof of liveness.

// Format /2 (PRODUCTION.md step 2): every entry carries a monotonic
// sequence number and issued_at, and the list carries the highest
// sequence it contains — a propagation watermark. A verifier holding
// sequence N knows it has every revocation up to N; lag is measured as
// now - issued_at of the signed list. Format /1 lists (no sequences) still
// verify, so caches and export bundles written before /2 keep working.
const FORMAT = 'unforkable-self-revocations/2';
const LEGACY_FORMAT = 'unforkable-self-revocations/1';
const FORMATS = [FORMAT, LEGACY_FORMAT];

function getOrCreateIssuerKey(db, cryptoLib) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS issuer_key (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      public_key TEXT NOT NULL,
      private_key TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);
  const row = db.prepare('SELECT * FROM issuer_key WHERE id = 1').get();
  if (row) return row;
  const { publicKeyPem, privateKeyPem } = cryptoLib.generateKeypair();
  const now = new Date().toISOString();
  // OR IGNORE: two instances sharing the DB may race to create the demo
  // key on first use; the loser re-reads the winner's row, so every
  // instance signs with the same key.
  db.prepare('INSERT OR IGNORE INTO issuer_key (id, public_key, private_key, created_at) VALUES (1, ?, ?, ?)')
    .run(publicKeyPem, privateKeyPem, now);
  return db.prepare('SELECT * FROM issuer_key WHERE id = 1').get();
}

// Canonical payload, format /1 (legacy): deterministic, entries sorted
// by passport_id. Kept so /1 lists cached or exported earlier verify.
function canonicalRevocationPayload(issuedAt, entries) {
  const parts = ['revocations', issuedAt];
  for (const e of entries) parts.push(`${e.passport_id}:${e.revoked_at}`);
  return parts.join('|');
}

// Canonical payload, format /2: a JSON array in a fixed field order, so
// no field value (an id or timestamp containing ':' or '|') can make two
// different lists sign the same bytes. Covers the list's issued_at, its
// sequence watermark, and every entry's sequence / passport / revoked_at
// / issued_at.
function canonicalRevocationPayloadV2(issuedAt, sequence, entries) {
  return `revocations/2|${JSON.stringify([
    issuedAt, sequence,
    entries.map((e) => [e.sequence, e.passport_id, e.revoked_at, e.issued_at]),
  ])}`;
}

function canonicalPayloadFor(list) {
  return list.format === LEGACY_FORMAT
    ? canonicalRevocationPayload(list.issued_at, list.entries)
    : canonicalRevocationPayloadV2(list.issued_at, list.sequence, list.entries);
}

// Record a revocation: set passports.revoked_at and append to the
// sequenced log in one transaction. Idempotent — revoking an already
// revoked passport keeps the original timestamp and sequence (revocation
// is final; a repeat is not a new revocation). Returns the log row.
function recordRevocation(db, passportId, now = new Date().toISOString()) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const existing = db.prepare('SELECT * FROM revocations WHERE passport_id = ?').get(passportId);
    if (existing) {
      db.exec('COMMIT');
      return { ...existing, created: false };
    }
    db.prepare('UPDATE passports SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL').run(now, passportId);
    const { revoked_at: revokedAt } = db.prepare('SELECT revoked_at FROM passports WHERE id = ?').get(passportId);
    db.prepare('INSERT INTO revocations (passport_id, revoked_at, issued_at) VALUES (?, ?, ?)')
      .run(passportId, revokedAt, now);
    const row = db.prepare('SELECT * FROM revocations WHERE passport_id = ?').get(passportId);
    db.exec('COMMIT');
    return { ...row, created: true };
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

function latestRevocation(db) {
  return db.prepare('SELECT * FROM revocations ORDER BY sequence DESC LIMIT 1').get() || null;
}

// opts.now (ms or Date) — for tests / deterministic replays.
// opts.keyStore — the issuer KeyStore that signs. When omitted, falls back
// to demo FileKeyStore on this db (library callers / legacy tests); the
// server always passes the keystore chosen by createKeyStoreFromEnv.
function buildRevocationList(db, cryptoLib, opts = {}) {
  const keyStore = opts.keyStore || new (require('./keystore').FileKeyStore)(db, cryptoLib);
  const rows = db.prepare(
    'SELECT sequence, passport_id, revoked_at, issued_at FROM revocations ORDER BY sequence',
  ).all();
  const entries = rows.map((r) => ({
    sequence: Number(r.sequence), passport_id: r.passport_id, revoked_at: r.revoked_at, issued_at: r.issued_at,
  }));
  const sequence = entries.length ? entries[entries.length - 1].sequence : 0;
  const issuedAt = new Date(opts.now != null ? opts.now : Date.now()).toISOString();
  const payload = canonicalRevocationPayloadV2(issuedAt, sequence, entries);
  const signature = keyStore.sign(payload);
  return {
    format: FORMAT,
    issued_at: issuedAt,
    sequence,
    entries,
    count: entries.length,
    public_key: keyStore.publicKey(),
    signature,
  };
}

// Propagation status at the origin. `now` in ms (default Date.now()).
//   latest_sequence / issued_at  the newest revocation (0 / null if none)
//   age_seconds                   now - that revocation's issued_at
//   list_issued_at                issued_at of the signed list the origin
//                                 serves right now (signed per request)
//   propagation_lag_seconds       now - list_issued_at: how far behind the
//                                 origin's list is. ~0 here because the
//                                 origin signs on demand; downstream copies
//                                 (edge caches, SDK caches) measure the same
//                                 formula against the list they hold —
//                                 scripts/check-revocation-propagation.js.
function revocationStatus(db, cryptoLib, { now = Date.now(), maxLagSeconds = null, keyStore } = {}) {
  const latest = latestRevocation(db);
  const list = buildRevocationList(db, cryptoLib, { now, keyStore });
  const secondsSince = (iso) => Math.max(0, (now - Date.parse(iso)) / 1000);
  const lag = secondsSince(list.issued_at);
  const status = {
    latest_sequence: latest ? Number(latest.sequence) : 0,
    latest_passport_id: latest ? latest.passport_id : null,
    issued_at: latest ? latest.issued_at : null,
    age_seconds: latest ? secondsSince(latest.issued_at) : null,
    list_issued_at: list.issued_at,
    list_sequence: list.sequence,
    propagation_lag_seconds: lag,
    count: list.count,
    now: new Date(now).toISOString(),
  };
  if (maxLagSeconds != null) {
    status.max_lag_seconds = maxLagSeconds;
    status.within_bound = lag <= maxLagSeconds;
  }
  return status;
}

// Verify a revocation list offline: signature must check out against
// the list's own embedded public key, over the canonical payload.
// For /2 lists, sequences must also be positive integers, strictly
// increasing, and the list watermark must equal the highest entry.
// Returns { valid: true } or { valid: false, reason }.
function verifyRevocationList(list, cryptoLib) {
  const malformed = (detail = 'Revocation list is malformed.') => ({ valid: false, reason: 'revocation_list_integrity', detail });
  if (!list || !FORMATS.includes(list.format) || !Array.isArray(list.entries)
    || typeof list.issued_at !== 'string' || typeof list.signature !== 'string'
    || typeof list.public_key !== 'string') {
    return malformed();
  }
  if (list.format === FORMAT) {
    if (!Number.isSafeInteger(list.sequence) || list.sequence < 0) return malformed('Revocation list sequence is not a non-negative integer.');
    let prev = 0;
    for (const e of list.entries) {
      if (!e || !Number.isSafeInteger(e.sequence) || e.sequence <= prev) {
        return malformed('Revocation list entry sequences are not strictly increasing positive integers.');
      }
      prev = e.sequence;
    }
    if (prev !== list.sequence) return malformed('Revocation list sequence does not match its newest entry.');
  }
  const valid = cryptoLib.verifySignature(list.public_key, canonicalPayloadFor(list), list.signature);
  if (!valid) {
    return { valid: false, reason: 'revocation_list_integrity', detail: 'Revocation list signature does not verify — the list was tampered with.' };
  }
  return { valid: true };
}

// The list's sequence watermark; null for a legacy /1 list (or no list).
function revocationSequence(list) {
  return list && Number.isSafeInteger(list.sequence) ? list.sequence : null;
}

function isRevokedInList(list, passportId) {
  if (!list || !Array.isArray(list.entries)) return null;
  return list.entries.find((e) => e.passport_id === passportId) || null;
}

module.exports = {
  FORMAT,
  LEGACY_FORMAT,
  FORMATS,
  getOrCreateIssuerKey,
  canonicalRevocationPayload,
  canonicalRevocationPayloadV2,
  canonicalPayloadFor,
  recordRevocation,
  latestRevocation,
  buildRevocationList,
  revocationStatus,
  revocationSequence,
  verifyRevocationList,
  isRevokedInList,
};
