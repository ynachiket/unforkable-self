'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const cryptoLib = require('../src/crypto');
const { verifyPassport, verifyReceipt } = require('../src/verify');

function makePassport(overrides = {}) {
  const { publicKeyPem, privateKeyPem } = cryptoLib.generateKeypair();
  return {
    passport: {
      id: 'test-001', holder: 'Test', attestor: 'Test agent', public_key: publicKeyPem,
      mandate_max_amount: 220, expires_at: new Date(Date.now() + 86400000).toISOString(),
      revoked_at: null, ...overrides,
    },
    privateKeyPem,
  };
}

test('verify passes for a good signature within mandate', () => {
  const { passport, privateKeyPem } = makePassport();
  const payload = 'payload|189.99';
  const sig = cryptoLib.signPayload(privateKeyPem, payload);
  const r = verifyPassport({ passport, payload, signature: sig, amount: 189.99 });
  assert.equal(r.verdict, 'VERIFIED');
  assert.equal(r.elapsed_ms < 100, true);
});

test('verify fails on tampered amount (mandate + receipt integrity)', () => {
  const { passport, privateKeyPem } = makePassport();
  // Build a real receipt, then tamper the amount
  const receipt = { id: 'R1', passport_id: passport.id, action: 'book', instruction: 'buy', merchant: 'Shop', amount: 189.99, currency: 'USD', scope: 's' };
  const payload = cryptoLib.canonicalPayload({ receipt_id: receipt.id, passport_id: receipt.passport_id, holder: passport.holder, agent: passport.attestor, instruction: receipt.instruction, action: receipt.action, merchant: receipt.merchant, amount: receipt.amount, currency: 'USD', scope: receipt.scope });
  receipt.payload = payload;
  receipt.hash = cryptoLib.sha256Hex(payload);
  receipt.signature = cryptoLib.signPayload(privateKeyPem, payload);
  const r = verifyReceipt({ passport, receipt, amount: 999 });
  assert.equal(r.verdict, 'FAILED');
  assert.equal(r.reason, 'receipt_integrity');
  assert.equal(r.checks.receipt_integrity, false);
});

test('verify fails when amount exceeds mandate', () => {
  const { passport, privateKeyPem } = makePassport();
  const payload = 'payload|999';
  const sig = cryptoLib.signPayload(privateKeyPem, payload);
  const r = verifyPassport({ passport, payload, signature: sig, amount: 999 });
  assert.equal(r.verdict, 'FAILED');
  assert.equal(r.reason, 'mandate_exceeded');
});

test('verify fails for expired passport', () => {
  const { passport, privateKeyPem } = makePassport({ expires_at: new Date(Date.now() - 1000).toISOString() });
  const sig = cryptoLib.signPayload(privateKeyPem, 'x');
  const r = verifyPassport({ passport, payload: 'x', signature: sig, amount: 10 });
  assert.equal(r.verdict, 'FAILED');
  assert.equal(r.reason, 'expired');
});

test('verify fails for revoked passport', () => {
  const { passport, privateKeyPem } = makePassport({ revoked_at: new Date().toISOString() });
  const sig = cryptoLib.signPayload(privateKeyPem, 'x');
  const r = verifyPassport({ passport, payload: 'x', signature: sig, amount: 10 });
  assert.equal(r.verdict, 'FAILED');
  assert.equal(r.reason, 'revoked');
});

test('verify fails for missing passport', () => {
  const r = verifyPassport({ passport: null, payload: 'x', signature: 'bad', amount: 10 });
  assert.equal(r.verdict, 'FAILED');
  assert.equal(r.reason, 'passport_not_found');
});
