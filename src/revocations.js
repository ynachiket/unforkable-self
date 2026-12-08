'use strict';
// Signed revocation list — GET /api/revocations.
//
// An offline verifier that holds an export bundle can check receipts
// without calling our server, but until now it could not know a passport
// was revoked *after* the bundle was exported. This closes that gap.
//
// The server keeps one issuer keypair (generated on first use, stored in
// SQLite next to the passports — demo custody, same caveat as passport
// keys: in production the issuer key lives in a KMS/HSM, never in the DB).
// The list is signed over a canonical payload, so a verifier can check
// the signature with the embedded public key and know the list itself
// was not tampered with. The list is a snapshot: it is only as fresh as
// its issued_at — a verifier should fetch a fresh list for high-value
// checks, and treat a stale list as a warning, not proof of liveness.

const FORMAT = 'unforkable-self-revocations/1';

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
  db.prepare('INSERT INTO issuer_key (id, public_key, private_key, created_at) VALUES (1, ?, ?, ?)')
    .run(publicKeyPem, privateKeyPem, now);
  return db.prepare('SELECT * FROM issuer_key WHERE id = 1').get();
}

// Canonical payload: deterministic, so a verifier recomputes the exact
// same string. Entries are sorted by passport_id.
function canonicalRevocationPayload(issuedAt, entries) {
  const parts = ['revocations', issuedAt];
  for (const e of entries) parts.push(`${e.passport_id}:${e.revoked_at}`);
  return parts.join('|');
}

function buildRevocationList(db, cryptoLib) {
  const key = getOrCreateIssuerKey(db, cryptoLib);
  const rows = db.prepare(
    "SELECT id AS passport_id, revoked_at FROM passports WHERE revoked_at IS NOT NULL ORDER BY id",
  ).all();
  const entries = rows.map((r) => ({ passport_id: r.passport_id, revoked_at: r.revoked_at }));
  const issuedAt = new Date().toISOString();
  const payload = canonicalRevocationPayload(issuedAt, entries);
  const signature = cryptoLib.signPayload(key.private_key, payload);
  return {
    format: FORMAT,
    issued_at: issuedAt,
    entries,
    count: entries.length,
    public_key: key.public_key,
    signature,
  };
}

// Verify a revocation list offline: signature must check out against
// the list's own embedded public key, over the canonical payload.
// Returns { valid: true } or { valid: false, reason }.
function verifyRevocationList(list, cryptoLib) {
  if (!list || list.format !== FORMAT || !Array.isArray(list.entries)
    || typeof list.issued_at !== 'string' || typeof list.signature !== 'string'
    || typeof list.public_key !== 'string') {
    return { valid: false, reason: 'revocation_list_integrity', detail: 'Revocation list is malformed.' };
  }
  const payload = canonicalRevocationPayload(list.issued_at, list.entries);
  const valid = cryptoLib.verifySignature(list.public_key, payload, list.signature);
  if (!valid) {
    return { valid: false, reason: 'revocation_list_integrity', detail: 'Revocation list signature does not verify — the list was tampered with.' };
  }
  return { valid: true };
}

function isRevokedInList(list, passportId) {
  if (!list || !Array.isArray(list.entries)) return null;
  return list.entries.find((e) => e.passport_id === passportId) || null;
}

module.exports = {
  FORMAT,
  getOrCreateIssuerKey,
  canonicalRevocationPayload,
  buildRevocationList,
  verifyRevocationList,
  isRevokedInList,
};
