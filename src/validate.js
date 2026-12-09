'use strict';
// Input validation for the public API. Returns { ok: true } or
// { ok: false, error, detail }. All failures are 400 invalid_input,
// except missing-field cases which keep the existing missing_fields code.
function isNonEmptyString(v, max = 1000) {
  return typeof v === 'string' && v.trim().length > 0 && v.length <= max;
}
function isFiniteNumber(v) {
  return typeof v === 'number' && Number.isFinite(v);
}
function isAmount(v) {
  return isFiniteNumber(v) && v > 0 && v <= 1000000;
}

const RECEIPT_ACTIONS = new Set(['book', 'pay', 'modify', 'cancel', 'verify', 'sell']);

const { validateCallbackUrl } = require('./webhooks');
const { detectPii, BLOCKED_TYPES } = require('./pii');

// Data minimization (PRODUCTION.md step 7): card numbers, private keys,
// SSNs and IBANs are rejected in any field we would store — before the
// receipt, passport, or append-only audit entry is written. The error
// names the field and the type, never echoes the value.
function rejectSensitive(body, fields) {
  for (const field of fields) {
    const v = body[field];
    if (typeof v !== 'string') continue;
    const hit = detectPii(v, { types: BLOCKED_TYPES })[0];
    if (hit) {
      return {
        ok: false, error: 'sensitive_data_rejected', field, type: hit.type,
        detail: `${field} looks like it contains a ${hit.type.replace(/_/g, ' ')}. This service does not store ${hit.type.replace(/_/g, ' ')}s — remove it and retry.`,
      };
    }
  }
  return null;
}

// Identifiers land verbatim in the append-only audit log (even when the
// passport doesn't exist), so they are held to an id charset: no spaces,
// no '@', no PEM blocks — and no card numbers (rejectSensitive).
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;
// True when an id is safe to persist verbatim (audit log, rate-limit
// buckets): id charset and no card number / other blocked PII.
function isSafeIdentifier(v) {
  return typeof v === 'string' && ID_RE.test(v) && detectPii(v, { types: BLOCKED_TYPES }).length === 0;
}
const RECEIPT_TEXT_FIELDS = ['passport_id', 'merchant', 'instruction', 'scope', 'booking_ref'];
const PASSPORT_TEXT_FIELDS = ['holder', 'role', 'attestor', 'anchor_type', 'anchor_detail', 'mandate_scope', 'mandate_detail'];

function validateReceiptBody(body) {
  if (!body || typeof body !== 'object') return { ok: false, error: 'invalid_input', detail: 'Body must be a JSON object.' };
  const { passport_id, action, merchant, amount, currency, instruction, scope, booking_ref, callback_url } = body;
  if (!isNonEmptyString(passport_id, 100)) return { ok: false, error: 'invalid_input', detail: 'passport_id must be a non-empty string.' };
  if (!isNonEmptyString(action, 50) || !RECEIPT_ACTIONS.has(action)) {
    return { ok: false, error: 'invalid_input', detail: `action must be one of: ${[...RECEIPT_ACTIONS].join(', ')}.` };
  }
  if (!isNonEmptyString(merchant, 200)) return { ok: false, error: 'invalid_input', detail: 'merchant must be a non-empty string (max 200 chars).' };
  if (!isAmount(amount)) return { ok: false, error: 'invalid_input', detail: 'amount must be a finite number > 0 and <= 1000000.' };
  if (currency !== undefined && (typeof currency !== 'string' || !/^[A-Z]{3}$/.test(currency))) {
    return { ok: false, error: 'invalid_input', detail: 'currency must be a 3-letter uppercase code, e.g. USD.' };
  }
  if (instruction !== undefined && (typeof instruction !== 'string' || instruction.length > 1000)) {
    return { ok: false, error: 'invalid_input', detail: 'instruction must be a string (max 1000 chars).' };
  }
  if (scope !== undefined && (typeof scope !== 'string' || scope.length > 200)) {
    return { ok: false, error: 'invalid_input', detail: 'scope must be a string (max 200 chars).' };
  }
  if (booking_ref !== undefined && booking_ref !== null && (typeof booking_ref !== 'string' || booking_ref.length > 100)) {
    return { ok: false, error: 'invalid_input', detail: 'booking_ref must be a string (max 100 chars).' };
  }
  if (callback_url !== undefined && callback_url !== null) {
    const c = validateCallbackUrl(callback_url);
    if (!c.ok) return { ok: false, error: 'invalid_input', detail: c.detail };
  }
  return rejectSensitive(body, RECEIPT_TEXT_FIELDS) || { ok: true };
}

function validateVerifyBody(body) {
  if (!body || typeof body !== 'object') return { ok: false, error: 'invalid_input', detail: 'Body must be a JSON object.' };
  const { passport_id, receipt_id, payload, signature, amount, action } = body;
  if (!isNonEmptyString(passport_id, 100)) return { ok: false, error: 'invalid_input', detail: 'passport_id must be a non-empty string.' };
  if (receipt_id !== undefined && !isNonEmptyString(receipt_id, 100)) {
    return { ok: false, error: 'invalid_input', detail: 'receipt_id must be a non-empty string.' };
  }
  const sensitive = rejectSensitive(body, ['passport_id', 'receipt_id']);
  if (sensitive) return sensitive;
  if (!ID_RE.test(passport_id)) return { ok: false, error: 'invalid_input', detail: 'passport_id may contain only letters, digits, . _ : - (max 100).' };
  if (receipt_id !== undefined && !ID_RE.test(receipt_id)) {
    return { ok: false, error: 'invalid_input', detail: 'receipt_id may contain only letters, digits, . _ : - (max 100).' };
  }
  if (amount !== undefined && amount !== null && !isFiniteNumber(amount)) {
    return { ok: false, error: 'invalid_input', detail: 'amount must be a finite number.' };
  }
  if (action !== undefined && action !== null && !isNonEmptyString(action, 50)) {
    return { ok: false, error: 'invalid_input', detail: 'action must be a non-empty string.' };
  }
  if (payload !== undefined && typeof payload !== 'string') {
    return { ok: false, error: 'invalid_input', detail: 'payload must be a string.' };
  }
  if (signature !== undefined && typeof signature !== 'string') {
    return { ok: false, error: 'invalid_input', detail: 'signature must be a string.' };
  }
  if (!receipt_id && !(payload && signature)) {
    return { ok: false, error: 'missing_fields', detail: 'Provide receipt_id, or payload + signature' };
  }
  return { ok: true };
}

function validatePassportBody(body) {
  if (!body || typeof body !== 'object') return { ok: false, error: 'invalid_input', detail: 'Body must be a JSON object.' };
  const { holder, attestor, anchor_type, mandate_scope, mandate_max_amount, expires_days } = body;
  if (!isNonEmptyString(holder, 200) || !isNonEmptyString(attestor, 200) ||
      !isNonEmptyString(anchor_type, 100) || !isNonEmptyString(mandate_scope, 200)) {
    return { ok: false, error: 'missing_fields', detail: 'holder, attestor, anchor_type and mandate_scope are required' };
  }
  if (mandate_max_amount !== undefined && mandate_max_amount !== null && !isFiniteNumber(mandate_max_amount)) {
    return { ok: false, error: 'invalid_input', detail: 'mandate_max_amount must be a finite number.' };
  }
  if (expires_days !== undefined && expires_days !== null && (!isFiniteNumber(expires_days) || expires_days <= 0)) {
    return { ok: false, error: 'invalid_input', detail: 'expires_days must be a positive number.' };
  }
  return rejectSensitive(body, PASSPORT_TEXT_FIELDS) || { ok: true };
}

function validateRenewBody(body) {
  if (!body || typeof body !== 'object') return { ok: false, error: 'invalid_input', detail: 'Body must be a JSON object.' };
  const { expires_days, expires_at } = body;
  if (expires_days !== undefined && expires_days !== null) {
    if (!isFiniteNumber(expires_days) || expires_days <= 0 || expires_days > 1825) {
      return { ok: false, error: 'invalid_input', detail: 'expires_days must be a positive number up to 1825 (5 years).' };
    }
    return { ok: true };
  }
  if (expires_at !== undefined && expires_at !== null) {
    const d = new Date(expires_at);
    if (typeof expires_at !== 'string' || Number.isNaN(d.getTime()) || d <= new Date()) {
      return { ok: false, error: 'invalid_input', detail: 'expires_at must be an ISO date in the future.' };
    }
    return { ok: true };
  }
  return { ok: false, error: 'missing_fields', detail: 'Provide expires_days or expires_at' };
}

module.exports = { isSafeIdentifier, validateReceiptBody, validateVerifyBody, validatePassportBody, validateRenewBody, RECEIPT_ACTIONS };
