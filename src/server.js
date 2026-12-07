'use strict';
const crypto = require('node:crypto');
const express = require('express');
const path = require('node:path');
const cryptoLib = require('./crypto');
const { openDb, publicPassport } = require('./db');
const { seed } = require('./seed');
const { verifyPassport, verifyReceipt } = require('./verify');
const { createRateLimiter } = require('./rateLimit');
const { requireApiKey, isAuthEnabled } = require('./auth');
const { validateReceiptBody, validateVerifyBody, validatePassportBody } = require('./validate');

const PORT = process.env.PORT || 3000;
// Demo signing is OFF by default. Set DEMO_SIGNING=1 only for a local
// demo/tamper test — never in production. Keys must live on the holder's device.
const DEMO_SIGNING = process.env.DEMO_SIGNING === '1';
const db = openDb();
const seeded = seed(db, cryptoLib);
if (seeded.length) console.log(`Seeded personas: ${seeded.join(', ')}`);

const app = express();
app.use(express.json({ limit: '64kb' }));
// Malformed JSON -> clear 400, not a crash / HTML error page.
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'invalid_json', detail: 'Request body is not valid JSON.' });
  }
  return next(err);
});
app.use(express.static(path.join(__dirname, '..', 'public')));

// Rate limits: 60/min per IP per endpoint by default.
// Override in tests / deploys with RATE_LIMIT_MAX / RATE_LIMIT_WINDOW_MS.
const verifyLimiter = createRateLimiter();
const receiptsLimiter = createRateLimiter();

function getPassport(id) {
  return db.prepare('SELECT * FROM passports WHERE id = ?').get(id);
}

// Enrich a public passport with mandate spend/remaining and revocation
// status, so the frontend can show them without a second call.
function enrichPassport(row) {
  if (!row) return null;
  const pub = publicPassport(row);
  const spent = db.prepare('SELECT COALESCE(SUM(amount), 0) AS s FROM receipts WHERE passport_id = ?').get(row.id).s;
  pub.mandate_spent = Number(spent) || 0;
  pub.mandate_remaining = pub.mandate_max_amount != null
    ? Math.max(0, pub.mandate_max_amount - pub.mandate_spent)
    : null;
  pub.revoked = !!row.revoked_at;
  return pub;
}

// --- Health ---
app.get('/api/health', (req, res) => {
  const passports = db.prepare('SELECT COUNT(*) AS n FROM passports').get().n;
  const receipts = db.prepare('SELECT COUNT(*) AS n FROM receipts').get().n;
  res.json({ ok: true, service: 'unforkable-self', passports, receipts, demo_signing: DEMO_SIGNING, auth_enabled: isAuthEnabled(), time: new Date().toISOString() });
});

// --- Passports ---
app.get('/api/passports', (req, res) => {
  const rows = db.prepare('SELECT * FROM passports ORDER BY passport_no').all();
  res.json(rows.map(enrichPassport));
});

app.get('/api/passports/:id', (req, res) => {
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  res.json(enrichPassport(row));
});

app.post('/api/passports', requireApiKey, (req, res) => {
  const v = validatePassportBody(req.body || {});
  if (!v.ok) return res.status(400).json({ error: v.error, detail: v.detail });
  const { holder, role, attestor, anchor_type, anchor_detail,
    mandate_max_amount, mandate_scope, mandate_detail, expires_days } = req.body;
  const { publicKeyPem, privateKeyPem } = cryptoLib.generateKeypair();
  const id = `p-${crypto.randomUUID().slice(0, 8)}`;
  const no = String(db.prepare('SELECT COUNT(*) AS n FROM passports').get().n + 1).padStart(3, '0');
  const now = new Date().toISOString();
  const expires = new Date(Date.now() + (Number(expires_days) || 365) * 24 * 3600 * 1000).toISOString();
  db.prepare(`INSERT INTO passports
    (id, passport_no, holder, role, attestor, anchor_type, anchor_detail,
     mandate_max_amount, mandate_scope, mandate_detail,
     public_key, private_key, fingerprint, expires_at, created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    id, no, holder, role || '', attestor, anchor_type, anchor_detail || '',
    mandate_max_amount != null ? Number(mandate_max_amount) : null,
    mandate_scope, mandate_detail || '',
    publicKeyPem, privateKeyPem, cryptoLib.fingerprint(publicKeyPem), expires, now,
  );
  // Private keys are NEVER returned in any API response, including at
  // issuance. The server is the demo custodian; in production keys live
  // on the holder's device and the server only ever sees public keys.
  res.status(201).json(enrichPassport(getPassport(id)));
});

app.post('/api/passports/:id/revoke', requireApiKey, (req, res) => {
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  const now = new Date().toISOString();
  db.prepare('UPDATE passports SET revoked_at = ? WHERE id = ?').run(now, req.params.id);
  res.json(enrichPassport(getPassport(req.params.id)));
});

// Demo-only signing endpoint, gated behind DEMO_SIGNING=1 (default off).
// Remove in production — keys must live on the holder's device.
app.post('/api/passports/:id/sign', requireApiKey, (req, res) => {
  if (!DEMO_SIGNING) {
    return res.status(403).json({
      error: 'demo_signing_disabled',
      detail: 'Demo signing is off. Set DEMO_SIGNING=1 for a local demo only; never in production.',
    });
  }
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  const { payload } = req.body || {};
  if (typeof payload !== 'string' || !payload) return res.status(400).json({ error: 'missing_fields', detail: 'payload (string) is required' });
  res.json({ passport_id: row.id, payload, signature: cryptoLib.signPayload(row.private_key, payload) });
});

// --- Receipts (AP2-style) ---
app.post('/api/receipts', requireApiKey, receiptsLimiter, (req, res) => {
  const v = validateReceiptBody(req.body || {});
  if (!v.ok) return res.status(400).json({ error: v.error, detail: v.detail });
  const { passport_id, action, instruction, merchant, amount, currency, scope } = req.body;
  const passport = getPassport(passport_id);
  if (!passport) return res.status(404).json({ error: 'passport_not_found' });
  // Mandate check before signing anything.
  if (passport.mandate_max_amount != null && Number(amount) > passport.mandate_max_amount) {
    return res.status(422).json({ error: 'mandate_exceeded', detail: `Amount ${amount} exceeds mandate max ${passport.mandate_max_amount}` });
  }
  if (passport.revoked_at) return res.status(422).json({ error: 'revoked', detail: 'Passport is revoked' });
  if (new Date(passport.expires_at) <= new Date()) return res.status(422).json({ error: 'expired', detail: 'Passport is expired' });

  const id = `RCP-${passport.passport_no}-${Date.now().toString(36).toUpperCase()}`;
  const payload = cryptoLib.canonicalPayload({
    receipt_id: id, passport_id: passport.id, holder: passport.holder,
    agent: passport.attestor, instruction: instruction || '', action,
    merchant, amount: Number(amount), currency: currency || 'USD',
    scope: scope || passport.mandate_scope,
  });
  const hash = cryptoLib.sha256Hex(payload);
  const signature = cryptoLib.signPayload(passport.private_key, payload);
  const now = new Date().toISOString();
  db.prepare(`INSERT INTO receipts
    (id, passport_id, action, instruction, merchant, amount, currency, scope, payload, hash, signature, created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    id, passport.id, action, instruction || '', merchant, Number(amount), currency || 'USD',
    scope || passport.mandate_scope, payload, hash, signature, now,
  );
  res.status(201).json(db.prepare('SELECT * FROM receipts WHERE id = ?').get(id));
});

app.get('/api/receipts/:id', (req, res) => {
  const row = db.prepare('SELECT * FROM receipts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'receipt_not_found' });
  res.json(row);
});

app.get('/api/receipts', (req, res) => {
  const rows = req.query.passport_id
    ? db.prepare('SELECT * FROM receipts WHERE passport_id = ? ORDER BY created_at DESC').all(req.query.passport_id)
    : db.prepare('SELECT * FROM receipts ORDER BY created_at DESC LIMIT 100').all();
  res.json(rows);
});

// --- Verify ---
// Body options:
//   { passport_id, receipt_id, amount?, action? }  — verify a stored receipt (tamper test: pass a different amount)
//   { passport_id, payload, signature, amount?, action? } — verify a raw signed payload
app.post('/api/verify', requireApiKey, verifyLimiter, (req, res) => {
  const v = validateVerifyBody(req.body || {});
  if (!v.ok) {
    const status = v.error === 'missing_fields' && !req.body?.passport_id ? 400 : 400;
    // Keep the original missing-passport_id shape (400 missing_fields).
    return res.status(status).json({ error: v.error, detail: v.detail });
  }
  const { passport_id, receipt_id, payload, signature, amount, action } = req.body;
  const passport = getPassport(passport_id);
  if (!passport) return res.status(404).json({ verdict: 'FAILED', reason: 'passport_not_found', detail: 'No passport with that id.', checks: { passport_exists: false } });

  if (receipt_id) {
    const receipt = db.prepare('SELECT * FROM receipts WHERE id = ? AND passport_id = ?').get(receipt_id, passport_id);
    if (!receipt) return res.status(404).json({ verdict: 'FAILED', reason: 'receipt_not_found', detail: 'No receipt with that id for this passport.' });
    return res.json(verifyReceipt({ passport, receipt, amount, action }));
  }
  return res.json(verifyPassport({ passport, payload, signature, amount, action }));
});

app.get('/api/docs', (req, res) => res.redirect('/docs/API.md'));

if (require.main === module) {
  if (!isAuthEnabled()) {
    console.log('WARNING: API_KEYS is not set — POST /api/* routes are open (local/demo mode). Set API_KEYS before any public deploy.');
  }
  app.listen(PORT, () => console.log(`Unforkable Self listening on http://localhost:${PORT} (demo_signing=${DEMO_SIGNING}, auth_enabled=${isAuthEnabled()})`));
}
module.exports = { app, db, DEMO_SIGNING, isAuthEnabled };
