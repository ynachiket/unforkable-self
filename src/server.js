'use strict';
const crypto = require('node:crypto');
const express = require('express');
const path = require('node:path');
const cryptoLib = require('./crypto');
const { openDb, publicPassport } = require('./db');
const { seed } = require('./seed');
const { verifyPassport, verifyReceipt } = require('./verify');

const PORT = process.env.PORT || 3000;
const db = openDb();
const seeded = seed(db, cryptoLib);
if (seeded.length) console.log(`Seeded personas: ${seeded.join(', ')}`);

const app = express();
app.use(express.json({ limit: '64kb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));

function getPassport(id) {
  return db.prepare('SELECT * FROM passports WHERE id = ?').get(id);
}

// --- Health ---
app.get('/api/health', (req, res) => {
  const passports = db.prepare('SELECT COUNT(*) AS n FROM passports').get().n;
  const receipts = db.prepare('SELECT COUNT(*) AS n FROM receipts').get().n;
  res.json({ ok: true, service: 'unforkable-self', passports, receipts, time: new Date().toISOString() });
});

// --- Passports ---
app.get('/api/passports', (req, res) => {
  const rows = db.prepare('SELECT * FROM passports ORDER BY passport_no').all();
  res.json(rows.map(publicPassport));
});

app.get('/api/passports/:id', (req, res) => {
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  res.json(publicPassport(row));
});

app.post('/api/passports', (req, res) => {
  const { holder, role, attestor, anchor_type, anchor_detail,
    mandate_max_amount, mandate_scope, mandate_detail, expires_days } = req.body || {};
  if (!holder || !attestor || !anchor_type || !mandate_scope) {
    return res.status(400).json({ error: 'missing_fields', detail: 'holder, attestor, anchor_type and mandate_scope are required' });
  }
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
  // Private key is returned ONLY at issuance. Callers must store it themselves.
  res.status(201).json({ ...publicPassport(getPassport(id)), private_key: privateKeyPem });
});

app.post('/api/passports/:id/revoke', (req, res) => {
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  const now = new Date().toISOString();
  db.prepare('UPDATE passports SET revoked_at = ? WHERE id = ?').run(now, req.params.id);
  res.json(publicPassport(getPassport(req.params.id)));
});

// Demo-only signing endpoint: signs a payload with the stored private key.
// Remove in production — keys must live on the holder's device.
app.post('/api/passports/:id/sign', (req, res) => {
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  const { payload } = req.body || {};
  if (typeof payload !== 'string' || !payload) return res.status(400).json({ error: 'missing_fields', detail: 'payload (string) is required' });
  res.json({ passport_id: row.id, payload, signature: cryptoLib.signPayload(row.private_key, payload) });
});

// --- Receipts (AP2-style) ---
app.post('/api/receipts', (req, res) => {
  const { passport_id, action, instruction, merchant, amount, currency, scope } = req.body || {};
  const passport = passport_id ? getPassport(passport_id) : null;
  if (!passport) return res.status(404).json({ error: 'passport_not_found' });
  if (!action || !merchant || amount == null) {
    return res.status(400).json({ error: 'missing_fields', detail: 'action, merchant and amount are required' });
  }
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
app.post('/api/verify', (req, res) => {
  const { passport_id, receipt_id, payload, signature, amount, action } = req.body || {};
  if (!passport_id) return res.status(400).json({ error: 'missing_fields', detail: 'passport_id is required' });
  const passport = getPassport(passport_id);
  if (!passport) return res.status(404).json({ verdict: 'FAILED', reason: 'passport_not_found', detail: 'No passport with that id.', checks: { passport_exists: false } });

  if (receipt_id) {
    const receipt = db.prepare('SELECT * FROM receipts WHERE id = ? AND passport_id = ?').get(receipt_id, passport_id);
    if (!receipt) return res.status(404).json({ verdict: 'FAILED', reason: 'receipt_not_found', detail: 'No receipt with that id for this passport.' });
    return res.json(verifyReceipt({ passport, receipt, amount, action }));
  }
  if (!payload || !signature) {
    return res.status(400).json({ error: 'missing_fields', detail: 'Provide receipt_id, or payload + signature' });
  }
  return res.json(verifyPassport({ passport, payload, signature, amount, action }));
});

app.get('/api/docs', (req, res) => res.redirect('/docs/API.md'));

if (require.main === module) {
  app.listen(PORT, () => console.log(`Unforkable Self listening on http://localhost:${PORT}`));
}
module.exports = { app, db };
