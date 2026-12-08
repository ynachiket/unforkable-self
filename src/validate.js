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
  return { ok: true };
}

function validateVerifyBody(body) {
  if (!body || typeof body !== 'object') return { ok: false, error: 'invalid_input', detail: 'Body must be a JSON object.' };
  const { passport_id, receipt_id, payload, signature, amount, action } = body;
  if (!isNonEmptyString(passport_id, 100)) return { ok: false, error: 'invalid_input', detail: 'passport_id must be a non-empty string.' };
  if (receipt_id !== undefined && !isNonEmptyString(receipt_id, 100)) {
    return { ok: false, error: 'invalid_input', detail: 'receipt_id must be a non-empty string.' };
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
  return { ok: true };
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

module.exports = { validateReceiptBody, validateVerifyBody, validatePassportBody, validateRenewBody, RECEIPT_ACTIONS };
