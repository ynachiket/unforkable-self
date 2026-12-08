'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const cryptoLib = require('../src/crypto');
const { validateCallbackUrl, buildWebhookPayload, deliverWebhook } = require('../src/webhooks');

// Unit: URL validation
test('callback_url validation: accepts http/https, rejects the rest', () => {
  assert.equal(validateCallbackUrl('https://partner.example.com/hooks/receipts').ok, true);
  assert.equal(validateCallbackUrl('http://127.0.0.1:4000/hook').ok, true);
  assert.equal(validateCallbackUrl('ftp://example.com/hook').ok, false);
  assert.equal(validateCallbackUrl('javascript:alert(1)').ok, false);
  assert.equal(validateCallbackUrl('https://user:pass@example.com/hook').ok, false);
  assert.equal(validateCallbackUrl('not-a-url').ok, false);
  assert.equal(validateCallbackUrl('').ok, false);
  assert.equal(validateCallbackUrl(123).ok, false);
  assert.equal(validateCallbackUrl(`https://example.com/${'x'.repeat(3000)}`).ok, false);
});

// Unit: delivery to a local capture server
test('deliverWebhook posts the signed receipt, no private keys', async () => {
  let got = null;
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      got = { headers: req.headers, body: JSON.parse(body) };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}/hook`;
  try {
    const { publicKeyPem, privateKeyPem } = cryptoLib.generateKeypair();
    const receipt = {
      id: 'RCP-002-TEST', passport_id: 'maya-002', action: 'book',
      merchant: 'Shop', amount: 50, currency: 'USD', scope: 's',
      payload: 'RCP-002-TEST|maya-002|Maya|agent|buy|book|Shop|50|USD|s',
      hash: cryptoLib.sha256Hex('x'), signature: cryptoLib.signPayload(privateKeyPem, 'x'),
    };
    const passport = { id: 'maya-002', passport_no: '002', holder: 'Maya', public_key: publicKeyPem, fingerprint: cryptoLib.fingerprint(publicKeyPem) };
    const payload = buildWebhookPayload({ receipt, passport, verification: { verdict: 'VERIFIED' } });
    assert.equal(await deliverWebhook(url, payload), true);
    assert.equal(got.body.event, 'receipt.created');
    assert.equal(got.body.receipt.id, 'RCP-002-TEST');
    assert.equal(got.body.passport.public_key, publicKeyPem);
    assert.equal(got.headers['x-unforkable-event'], 'receipt.created');
    assert.equal(got.headers['x-unforkable-signature'], receipt.signature);
    assert.ok(!JSON.stringify(got.body).includes('private_key'), 'payload must never contain a private key');
    assert.ok(!JSON.stringify(got.body).includes(privateKeyPem), 'payload must never contain the private key value');
  } finally {
    server.close();
  }
});

test('deliverWebhook returns false (never throws) on 500 / unreachable', async () => {
  const bad = http.createServer((req, res) => { res.writeHead(500); res.end(); });
  await new Promise((r) => bad.listen(0, '127.0.0.1', r));
  try {
    const url = `http://127.0.0.1:${bad.address().port}/hook`;
    assert.equal(await deliverWebhook(url, { receipt: { signature: 'x' } }), false);
  } finally {
    bad.close();
  }
  assert.equal(await deliverWebhook('http://127.0.0.1:1/hook', { receipt: { signature: 'x' } }), false);
});

// API integration: receipt creation with a callback_url
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-webhook-')), 'test.db');
process.env.PORT = '0';
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app } = require('../src/server');

let server, base;
test.before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());

async function post(p, body) {
  const res = await fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return { status: res.status, data: await res.json() };
}

test('receipt with callback_url fires a webhook, bad URL is 400', async () => {
  const received = [];
  const hook = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { received.push(JSON.parse(body)); res.writeHead(200); res.end('{}'); });
  });
  await new Promise((r) => hook.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${hook.address().port}/hook`;
  try {
    const bad = await post('/api/receipts', {
      passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 50, callback_url: 'ftp://example.com/x',
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.data.error, 'invalid_input');

    const ok = await post('/api/receipts', {
      passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 50, callback_url: url,
    });
    assert.equal(ok.status, 201);
    // Fire-and-forget delivery: poll briefly for the callback.
    const deadline = Date.now() + 2000;
    while (received.length === 0 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
    assert.equal(received.length, 1);
    assert.equal(received[0].event, 'receipt.created');
    assert.equal(received[0].receipt.id, ok.data.id);
    assert.equal(received[0].verification.verdict, 'VERIFIED');

    const plain = await post('/api/receipts', {
      passport_id: 'maya-002', action: 'book', merchant: 'Shop', amount: 50,
    });
    assert.equal(plain.status, 201);
  } finally {
    hook.close();
  }
});
