'use strict';
const { detectPii, BLOCKED_TYPES } = require('./pii');
// Idempotent receipt creation (PRODUCTION.md step 4).
//
// A client retrying POST /api/receipts with the same Idempotency-Key
// (header) or idempotency_key (body field) gets the original receipt
// back — same receipt ID, nothing re-signed, no second charge against
// the mandate, no second webhook. Reusing a key for a *different*
// request is a client bug and returns 409 idempotency_key_conflict.
//
// Keys live in the idempotency_keys table:
//   (scope, idem_key) → request_hash, receipt_id, created_at, expires_at
// - scope: SHA-256 fingerprint of the caller's API key (or 'public' when
//   auth is off), so two callers can never collide on — or probe — each
//   other's keys. The API key itself is never stored.
// - request_hash: SHA-256 of a canonical JSON of the normalised request
//   fields (idempotency_key itself excluded), so key order / whitespace
//   in the JSON body don't matter, but any changed field does.
// - TTL: 24h (IDEMPOTENCY_TTL_MS). Expired keys are treated as absent
//   and purged lazily on the next receipt creation.
// Only successful creations are recorded: a request that failed
// validation / mandate / revocation stored nothing and may be retried
// with the same key once fixed.
const crypto = require('node:crypto');

const DEFAULT_TTL_MS = 24 * 60 * 60 * 1000;
const KEY_PATTERN = /^[\x21-\x7E]{1,255}$/; // printable ASCII, no spaces, max 255

function ttlMs() {
  const n = Number(process.env.IDEMPOTENCY_TTL_MS);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_TTL_MS;
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

// Pull the key from the header or body. Both present and different → error.
function extractIdempotencyKey(req) {
  const header = req.get('Idempotency-Key');
  const body = req.body && req.body.idempotency_key;
  if (body !== undefined && body !== null && typeof body !== 'string') {
    return { ok: false, error: 'invalid_input', detail: 'idempotency_key must be a string.' };
  }
  const h = header !== undefined ? header : null;
  const b = body !== undefined ? body : null;
  if (h !== null && b !== null && h !== b) {
    return { ok: false, error: 'invalid_input', detail: 'Idempotency-Key header and idempotency_key field differ; send one, or the same value in both.' };
  }
  const key = h !== null ? h : b;
  if (key === null) return { ok: true, key: null };
  if (!KEY_PATTERN.test(key)) {
    return { ok: false, error: 'invalid_input', detail: 'Idempotency key must be 1-255 printable ASCII characters (no spaces).' };
  }
  // Data minimization (step 7): keys are stored for 24h — a card number
  // or similar used as a key is rejected, never stored.
  const hit = detectPii(key, { types: BLOCKED_TYPES })[0];
  if (hit) {
    return { ok: false, error: 'sensitive_data_rejected', detail: `Idempotency key looks like a ${hit.type.replace(/_/g, ' ')}. Use a random value (e.g. a UUID).` };
  }
  return { ok: true, key };
}

// Scope keys per caller: fingerprint of the API key, never the key.
function callerScope(req) {
  const apiKey = req.get('X-API-Key');
  return apiKey ? `key:${sha256Hex(apiKey).slice(0, 32)}` : 'public';
}

// Canonical hash of the fields that define a receipt request. Absent and
// null are the same; amount is compared as a number.
function requestHash(body) {
  const fields = ['passport_id', 'action', 'instruction', 'merchant', 'amount', 'currency', 'scope', 'booking_ref', 'callback_url'];
  const norm = {};
  for (const f of fields) {
    const v = body[f];
    norm[f] = v === undefined ? null : (f === 'amount' ? Number(v) : v);
  }
  return sha256Hex(JSON.stringify(norm));
}

function purgeExpired(db, now = new Date()) {
  db.prepare('DELETE FROM idempotency_keys WHERE expires_at <= ?').run(now.toISOString());
}

// Returns null (unknown / expired key) or the stored row.
function lookup(db, scope, key, now = new Date()) {
  const row = db.prepare('SELECT * FROM idempotency_keys WHERE scope = ? AND idem_key = ?').get(scope, key);
  if (!row) return null;
  if (row.expires_at <= now.toISOString()) return null;
  return row;
}

function record(db, { scope, key, hash, receiptId, now = new Date() }) {
  db.prepare(`INSERT OR REPLACE INTO idempotency_keys
    (scope, idem_key, request_hash, receipt_id, created_at, expires_at)
    VALUES (?,?,?,?,?,?)`).run(
    scope, key, hash, receiptId, now.toISOString(), new Date(now.getTime() + ttlMs()).toISOString(),
  );
}

module.exports = {
  DEFAULT_TTL_MS, extractIdempotencyKey, callerScope, requestHash,
  purgeExpired, lookup, record, ttlMs,
};
