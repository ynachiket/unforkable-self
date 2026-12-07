'use strict';
const crypto = require('node:crypto');

// Canonical payload: deterministic, pipe-joined, no JSON key-order surprises.
// Same format as the Phase 0 demo, extended with action/merchant/scope.
// booking_ref is appended ONLY when present, so receipts issued before it
// existed still recompute to the exact same payload (backwards-compatible).
function canonicalPayload(fields) {
  const parts = [
    fields.receipt_id || '',
    fields.passport_id || '',
    fields.holder || '',
    fields.agent || '',
    fields.instruction || '',
    fields.action || '',
    fields.merchant || '',
    String(fields.amount),
    fields.currency || 'USD',
    fields.scope || '',
  ];
  if (fields.booking_ref) parts.push(fields.booking_ref);
  return parts.join('|');
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function generateKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function fingerprint(publicKeyPem) {
  return sha256Hex(publicKeyPem);
}

function signPayload(privateKeyPem, payload) {
  const key = crypto.createPrivateKey(privateKeyPem);
  return crypto.sign(null, Buffer.from(payload, 'utf8'), key).toString('base64');
}

function verifySignature(publicKeyPem, payload, signatureBase64) {
  try {
    const key = crypto.createPublicKey(publicKeyPem);
    const sig = Buffer.from(signatureBase64, 'base64');
    return crypto.verify(null, Buffer.from(payload, 'utf8'), key, sig);
  } catch {
    return false;
  }
}

module.exports = { canonicalPayload, sha256Hex, generateKeypair, fingerprint, signPayload, verifySignature };
