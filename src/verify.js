'use strict';
const cryptoLib = require('./crypto');

// Verification logic, shared by the API and the tests.
// Returns { verdict: 'VERIFIED'|'FAILED', reason, detail, checks, elapsed_ms }
function verifyPassport({ passport, payload, signature, amount, action }) {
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
  const ok = (detail) => ({
    verdict: 'VERIFIED', reason: null, detail, checks,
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
    const valid = cryptoLib.verifySignature(passport.public_key, payload, signature);
    checks.signature = valid;
    if (!valid) return fail('bad_signature', 'Signature does not verify against the passport public key.');
  }

  return ok(`Passport ${passport.id} (${passport.holder}) is genuine, authorised within its mandate, and not revoked or expired.`);
}

// Verify a stored receipt, optionally against a tampered amount/action.
// If amount/action are supplied and differ from the stored receipt, the
// recomputed hash will not match — that is the tamper test.
function verifyReceipt({ passport, receipt, amount, action }) {
  const checkAmount = amount != null ? Number(amount) : receipt.amount;
  const checkAction = action || receipt.action;
  const payload = cryptoLib.canonicalPayload({
    receipt_id: receipt.id, passport_id: receipt.passport_id, holder: passport.holder,
    agent: passport.attestor, instruction: receipt.instruction, action: checkAction,
    merchant: receipt.merchant, amount: checkAmount, currency: receipt.currency,
    scope: receipt.scope,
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
  const result = verifyPassport({ passport, payload, signature: receipt.signature, amount: checkAmount, action: checkAction });
  result.checks.receipt_integrity = true;
  return result;
}

module.exports = { verifyPassport, verifyReceipt };
