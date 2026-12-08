'use strict';
// Passport key rotation — POST /api/passports/:id/rotate.
//
// When a holder loses a device or suspects a key compromise, the
// passport gets a fresh Ed25519 keypair. The retired public key is kept
// in passport_keys (public keys only — never private keys) so receipts
// signed before the rotation still verify: verification tries the
// current key first, then each previous key in rotation order.
// A rotated-away key can never sign new receipts — the server signs
// only with the current private key — it can only keep old receipts
// verifiable. Revoked passports cannot rotate: rotation is recovery,
// revocation is final.

function listPreviousKeys(db, passportId) {
  return db.prepare(
    'SELECT public_key, fingerprint, rotated_at FROM passport_keys WHERE passport_id = ? ORDER BY id ASC',
  ).all(passportId);
}

function rotatePassportKey(db, passport, cryptoLib) {
  const now = new Date().toISOString();
  const { publicKeyPem, privateKeyPem } = cryptoLib.generateKeypair();
  db.exec('BEGIN');
  try {
    // Retire the current public key into history, in rotation order.
    db.prepare(
      'INSERT INTO passport_keys (passport_id, public_key, fingerprint, rotated_at) VALUES (?, ?, ?, ?)',
    ).run(passport.id, passport.public_key, passport.fingerprint, now);
    db.prepare(
      'UPDATE passports SET public_key = ?, private_key = ?, fingerprint = ?, key_rotated_at = ? WHERE id = ?',
    ).run(publicKeyPem, privateKeyPem, cryptoLib.fingerprint(publicKeyPem), now, passport.id);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
  return {
    public_key: publicKeyPem,
    fingerprint: cryptoLib.fingerprint(publicKeyPem),
    rotated_at: now,
  };
}

module.exports = { listPreviousKeys, rotatePassportKey };
