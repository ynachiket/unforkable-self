'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const cryptoLib = require('../src/crypto');

test('Ed25519: sign then verify passes', () => {
  const { publicKeyPem, privateKeyPem } = cryptoLib.generateKeypair();
  const payload = 'RCP-002|X|Maya|agent|buy|book|Shop|189.99|USD|scope';
  const sig = cryptoLib.signPayload(privateKeyPem, payload);
  assert.equal(cryptoLib.verifySignature(publicKeyPem, payload, sig), true);
});

test('Ed25519: tampered payload fails', () => {
  const { publicKeyPem, privateKeyPem } = cryptoLib.generateKeypair();
  const sig = cryptoLib.signPayload(privateKeyPem, 'amount|189.99');
  assert.equal(cryptoLib.verifySignature(publicKeyPem, 'amount|999', sig), false);
});

test('Ed25519: wrong key fails', () => {
  const a = cryptoLib.generateKeypair();
  const b = cryptoLib.generateKeypair();
  const sig = cryptoLib.signPayload(a.privateKeyPem, 'hello');
  assert.equal(cryptoLib.verifySignature(b.publicKeyPem, 'hello', sig), false);
});

test('SHA-256 is deterministic', () => {
  assert.equal(cryptoLib.sha256Hex('abc'), cryptoLib.sha256Hex('abc'));
  assert.notEqual(cryptoLib.sha256Hex('abc'), cryptoLib.sha256Hex('abd'));
  assert.equal(cryptoLib.sha256Hex('abc').length, 64);
});

test('canonical payload is deterministic', () => {
  const f = { receipt_id: 'R1', passport_id: 'p', holder: 'Maya', agent: 'a', instruction: 'buy', action: 'book', merchant: 'Shop', amount: 10, currency: 'USD', scope: 's' };
  assert.equal(cryptoLib.canonicalPayload(f), cryptoLib.canonicalPayload(f));
});
