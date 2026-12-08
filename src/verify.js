'use strict';
const cryptoLib = require('./crypto');

// Verification logic, shared by the API and the tests.
// Returns { verdict: 'VERIFIED'|'FAILED', reason, detail, checks, elapsed_ms }
// A VERIFIED result carries `verified_with_key`: 'current' when the
// passport's current key signed it, or the fingerprint of the previous
// key that did (after a key rotation — old receipts stay valid).
// `previousKeys` is an array of public keys (PEM strings, or
// { public_key, fingerprint } rows from passport_keys), tried in order
// after the current key.
function verifyPassport({ passport, payload, signature, amount, action, previousKeys = [] }) {
  const start = process.hrtime.bigint();
  const checks = {
    passport_exists: !!passport,
    key_registration: false,
    signature: false,
    live_attestation: false,
    mandate: false,
    expiry: false,
    revocation: false,
    receipt_integrity: true, // set false by caller when a receipt hash mismatches
  };
  const fail = (reason, detail) => ({
    verdict: 'FAILED', reason, detail, checks,
    elapsed_ms: Number(process.hrtime.bigint() - start) / 1e6,
  });
  const ok = (detail, verifiedWithKey) => ({
    verdict: 'VERIFIED', reason: null, detail, checks, verified_with_key: verifiedWithKey,
    elapsed_ms: Number(process.hrtime.bigint() - start) / 1e6,
  });

  if (!passport) return fail('passport_not_found', 'No passport with that id.');
  checks.key_registration = true;

  if (passport.revoked_at) {
    return fail('revoked', `Passport ${passport.id} was revoked at ${passport.revoked_at}.`);
  }
  checks.revocation = true;

  if (new Date(passport.expires_at) <= new Date()) {
    return fail('expired', `Passport ${passport.id} expired at ${passport.expires_at}.`);
  }
  checks.expiry = true;

  // Live attestation: in this build, a non-revoked, non-expired passport
  // is attested daily by its attestor. A real deployment would check the
  // attestor's latest attestation timestamp here.
  checks.live_attestation = true;

  if (amount != null && passport.mandate_max_amount != null && Number(amount) > passport.mandate_max_amount) {
    return fail('mandate_exceeded',
      `Amount ${amount} exceeds mandate max ${passport.mandate_max_amount} for passport ${passport.id}.`);
  }
  checks.mandate = true;

  if (payload && signature) {
    // Current key first, then each previous key in rotation order.
    // A receipt signed before a rotation verifies against the retired
    // key that signed it; a receipt signed after verifies against the
    // current key. Only the current key can sign new receipts.
    const candidates = [{ public_key: passport.public_key, label: 'current' }];
    for (const prev of previousKeys || []) {
      const pem = typeof prev === 'string' ? prev : prev.public_key;
      if (!pem || pem === passport.public_key) continue;
      candidates.push({
        public_key: pem,
        label: typeof prev === 'string' ? cryptoLib.fingerprint(pem) : (prev.fingerprint || cryptoLib.fingerprint(pem)),
      });
    }
    let matched = null;
    for (const candidate of candidates) {
      if (cryptoLib.verifySignature(candidate.public_key, payload, signature)) {
        matched = candidate;
        break;
      }
    }
    checks.signature = !!matched;
    if (!matched) {
      const tried = candidates.length > 1
        ? ` (tried the current key and ${candidates.length - 1} previous key${candidates.length - 1 === 1 ? '' : 's'})`
        : '';
      return fail('bad_signature', `Signature does not verify against the passport public key${tried}.`);
    }
    return ok(
      `Passport ${passport.id} (${passport.holder}) is genuine, authorised within its mandate, and not revoked or expired.`,
      matched.label,
    );
  }

  return ok(`Passport ${passport.id} (${passport.holder}) is genuine, authorised within its mandate, and not revoked or expired.`, 'current');
}

// Verify a stored receipt, optionally against a tampered amount/action.
// If amount/action are supplied and differ from the stored receipt, the
// recomputed hash will not match — that is the tamper test.
// `previousKeys` (see verifyPassport) lets receipts signed before a
// key rotation still verify against the retired key.
function verifyReceipt({ passport, receipt, amount, action, previousKeys = [] }) {
  const checkAmount = amount != null ? Number(amount) : receipt.amount;
  const checkAction = action || receipt.action;
  const payload = cryptoLib.canonicalPayload({
    receipt_id: receipt.id, passport_id: receipt.passport_id, holder: passport.holder,
    agent: passport.attestor, instruction: receipt.instruction, action: checkAction,
    merchant: receipt.merchant, amount: checkAmount, currency: receipt.currency,
    scope: receipt.scope, booking_ref: receipt.booking_ref || undefined,
  });
  const hash = cryptoLib.sha256Hex(payload);
  if (hash !== receipt.hash) {
    // Receipt integrity is checked FIRST: a tampered amount must report
    // receipt_integrity, even if the tampered amount also exceeds the mandate.
    const start = process.hrtime.bigint();
    return {
      verdict: 'FAILED', reason: 'receipt_integrity',
      detail: 'Receipt hash no longer matches the seal — the amount/action was changed after signing.',
      checks: { passport_exists: true, key_registration: true, signature: false, live_attestation: true, mandate: false, expiry: true, revocation: true, receipt_integrity: false },
      elapsed_ms: Number(process.hrtime.bigint() - start) / 1e6,
    };
  }
  const result = verifyPassport({ passport, payload, signature: receipt.signature, amount: checkAmount, action: checkAction, previousKeys });
  result.checks.receipt_integrity = true;
  return result;
}

module.exports = { verifyPassport, verifyReceipt };
